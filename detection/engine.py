"""
HybridDetectionEngine - the main IDPS orchestration layer.

Pipeline:

    Packet
      ↓
    Normalization
      ↓
    Traffic Context
      ↓
    ARP / DNS detection
      ↓
    Flow Tracking
      ↓
    Feature Extraction
      ↓
    ML Detectors
      ↓
    Anomaly Detection
      ↓
    Signature / Port Scan Detection
      ↓
    Risk Engine
      ↓
    Prevention
      ↓
    Database

The engine is instantiated once at API startup and reused across requests.
"""

from __future__ import annotations

import logging
from typing import Dict, List, Optional

from config.settings import get_config

from feature_engineering.packet_normalizer import (
    NormalizedPacket,
    normalize_dict_packet,
)

from feature_engineering.flow_tracker import FlowTracker

from feature_engineering.feature_extractor import (
    extract_features,
    to_ordered_vector,
)

from detection.ml_detector import DetectorRegistry
from detection.anomaly_detector import AnomalyDetector
from detection.arp_detector import ArpSpoofDetector
from detection.dns_detector import DnsSpoofDetector
from detection.signature_detector import SignatureDetector
from detection.port_scan_detector import PortScanDetector
from detection.traffic_context import TrafficContextDetector
from detection.risk_engine import RiskEngine

from prevention.prevention_engine import PreventionEngine

from database.db import (
    save_event,
    save_spoofing_alert,
)


logger = logging.getLogger("idps.engine")


class HybridDetectionEngine:

    def __init__(self, config: Optional[dict] = None):

        self.config = config or get_config()

        # ---------------------------------------------------------
        # FLOW TRACKING
        # ---------------------------------------------------------

        self.flow_tracker = FlowTracker(
            idle_timeout=self.config["features"][
                "flow_timeout_seconds"
            ],
            hard_timeout=self.config["features"][
                "flow_active_timeout_seconds"
            ],
        )

        # ---------------------------------------------------------
        # SUPERVISED ML DETECTORS
        # ---------------------------------------------------------

        self.detector_registry = DetectorRegistry(
            self.config
        )

        # ---------------------------------------------------------
        # ANOMALY DETECTOR
        # ---------------------------------------------------------

        anomaly_spec = self.config["models"]["detectors"][
            "anomaly"
        ]

        self.anomaly_detector = AnomalyDetector(
            model_dir=anomaly_spec["dir"],
            model_file=anomaly_spec["model_file"],
            features_file=anomaly_spec["features_file"],
            preprocessing_file=anomaly_spec[
                "preprocessing_file"
            ],
            metrics_file=anomaly_spec["metrics_file"],
        )

        # ---------------------------------------------------------
        # ARP SPOOFING DETECTOR
        # ---------------------------------------------------------

        arp_cfg = self.config["arp_detection"]

        self.arp_detector = ArpSpoofDetector(
            gateway_ip=arp_cfg.get("gateway_ip"),
            gateway_mac=arp_cfg.get("gateway_mac"),
            max_macs_per_ip=arp_cfg.get(
                "max_macs_per_ip",
                1,
            ),
        )

        # ---------------------------------------------------------
        # DNS SPOOFING DETECTOR
        # ---------------------------------------------------------

        dns_cfg = self.config["dns_detection"]

        self.dns_detector = DnsSpoofDetector(
            pending_ttl=dns_cfg.get(
                "pending_query_ttl_seconds",
                10,
            ),
            trusted_servers=dns_cfg.get(
                "trusted_dns_servers",
                [],
            ),
        )

        # ---------------------------------------------------------
        # SIGNATURE DETECTOR
        # ---------------------------------------------------------

        self.signature_detector = SignatureDetector()

        # ---------------------------------------------------------
        # PORT SCAN DETECTOR
        # ---------------------------------------------------------

        self.port_scan_detector = PortScanDetector()

        # ---------------------------------------------------------
        # TRAFFIC CONTEXT DETECTOR
        # ---------------------------------------------------------

        self.traffic_context_detector = (
            TrafficContextDetector()
        )

        # ---------------------------------------------------------
        # RISK ENGINE
        # ---------------------------------------------------------

        self.risk_engine = RiskEngine(
            self.config
        )

        # ---------------------------------------------------------
        # PREVENTION ENGINE
        # ---------------------------------------------------------

        self.prevention_engine = PreventionEngine(
            self.config
        )

        logger.info(
            "HybridDetectionEngine initialized"
        )

    # -------------------------------------------------------------------
    # /detect
    #
    # Manual feature-vector testing.
    #
    # Traffic context is not used here because this endpoint receives
    # features rather than a complete packet.
    # -------------------------------------------------------------------

    def detect_from_features(
        self,
        features: Dict[str, float],
    ) -> Dict:

        vector = to_ordered_vector(
            features
        )

        # ---------------------------------------------------------
        # SUPERVISED ML
        # ---------------------------------------------------------

        ml_results = (
            self.detector_registry.predict_all(
                vector
            )
        )

        # ---------------------------------------------------------
        # ANOMALY DETECTION
        # ---------------------------------------------------------

        anomaly_result = None

        if self.anomaly_detector.loaded:

            try:

                anomaly_result = (
                    self.anomaly_detector.score(
                        vector
                    )
                )

            except Exception as e:

                logger.error(
                    f"Anomaly scoring failed: {e}"
                )

        # ---------------------------------------------------------
        # RISK ENGINE
        # ---------------------------------------------------------

        risk = self.risk_engine.evaluate(
            ml_results=ml_results,
            anomaly_result=anomaly_result,
        )

        # ---------------------------------------------------------
        # PREVENTION
        # ---------------------------------------------------------

        prevention = (
            self.prevention_engine.apply(
                risk.decision,
                source_ip=None,
                reason="; ".join(
                    risk.reasons
                ),
            )
        )

        # ---------------------------------------------------------
        # DETECTOR LABEL
        # ---------------------------------------------------------

        detector_label = (
            ",".join(
                risk.contributing_detectors
            )
            if risk.contributing_detectors
            else "none"
        )

        # ---------------------------------------------------------
        # DATABASE
        # ---------------------------------------------------------

        event_id = save_event(

            source_ip=None,

            destination_ip=None,

            source_port=None,

            destination_port=(
                int(
                    features.get(
                        "destination_port",
                        0,
                    )
                )
                or None
            ),

            protocol=None,

            detector=detector_label,

            prediction=(
                "ATTACK"
                if risk.decision != "ALLOW"
                else "BENIGN"
            ),

            confidence=max(
                [
                    r["confidence"]
                    for r in ml_results
                    if "confidence" in r
                ],
                default=0.0,
            ),

            risk_score=risk.risk_score,

            severity=risk.severity,

            reasons=risk.reasons,

            decision=risk.decision,

            prevention_status=(
                prevention.prevention_status
            ),

            raw_features=features,
        )

        # ---------------------------------------------------------
        # RESPONSE
        # ---------------------------------------------------------

        return {

            "event_id": event_id,

            "ml_results": ml_results,

            "anomaly_result": anomaly_result,

            "risk_score": risk.risk_score,

            "severity": risk.severity,

            "decision": risk.decision,

            "action": risk.action,

            "reasons": risk.reasons,

            "prevention_status": (
                prevention.prevention_status
            ),
        }

    # -------------------------------------------------------------------
    # /packet/detect
    #
    # Full packet-based detection pipeline.
    # -------------------------------------------------------------------

    def detect_from_packet(
        self,
        packet_dict: Dict,
    ) -> Dict:

        # ---------------------------------------------------------
        # NORMALIZE PACKET
        # ---------------------------------------------------------

        np_pkt: NormalizedPacket = (
            normalize_dict_packet(
                packet_dict
            )
        )

        # ---------------------------------------------------------
        # TRAFFIC CONTEXT
        # ---------------------------------------------------------

        traffic_context = (
            self.traffic_context_detector.detect(
                np_pkt
            )
        )

        # ---------------------------------------------------------
        # ARP DETECTION
        # ---------------------------------------------------------

        arp_alerts = (
            self.arp_detector.process(
                np_pkt
            )
        )

        # ---------------------------------------------------------
        # DNS DETECTION
        # ---------------------------------------------------------

        dns_alerts = (
            self.dns_detector.process(
                np_pkt
            )
        )

        # ---------------------------------------------------------
        # SAVE ARP ALERTS
        # ---------------------------------------------------------

        for alert in arp_alerts:

            save_spoofing_alert(

                attack_type=alert.attack_type,

                source_ip=alert.source_ip,

                source_mac=alert.source_mac,

                affected_ip=alert.affected_ip,

                observed_mac=alert.observed_mac,

                previous_mac=alert.previous_mac,

                severity=alert.severity,

                reason=alert.reason,
            )

        # ---------------------------------------------------------
        # SAVE DNS ALERTS
        # ---------------------------------------------------------

        for alert in dns_alerts:

            save_spoofing_alert(

                attack_type=alert.attack_type,

                source_ip=alert.source_ip,

                dns_query=alert.dns_query,

                dns_expected=alert.dns_expected,

                dns_observed=alert.dns_observed,

                severity=alert.severity,

                reason=alert.reason,
            )

        # ---------------------------------------------------------
        # INITIALIZE DETECTION RESULTS
        # ---------------------------------------------------------

        ml_results: List[Dict] = []

        anomaly_result = None

        signature_alerts = []

        port_scan_alerts = []

        flow_features = None

        # ---------------------------------------------------------
        # FLOW / ML PROCESSING
        # ---------------------------------------------------------

        has_ip = (
            np_pkt.src_ip is not None
            and np_pkt.dst_ip is not None
        )

        if has_ip:

            # ---------------------------------------------
            # FLOW TRACKING
            # ---------------------------------------------

            flow = (
                self.flow_tracker.update(
                    np_pkt
                )
            )

            # ---------------------------------------------
            # SIGNATURE DETECTION
            # ---------------------------------------------

            signature_alerts = (
                self.signature_detector.evaluate(
                    flow
                )
            )

            # ---------------------------------------------
            # PORT SCAN DETECTION
            # ---------------------------------------------

            if np_pkt.dst_port is not None:

                port_scan_alerts = (
                    self.port_scan_detector.observe(

                        np_pkt.src_ip,

                        np_pkt.dst_ip,

                        np_pkt.dst_port,

                        timestamp=np_pkt.timestamp,
                    )
                )

            # ---------------------------------------------
            # ML + ANOMALY
            #
            # Only run after enough packets exist to
            # produce meaningful flow statistics.
            # ---------------------------------------------

            if flow.total_packets >= 2:

                flow_features = (
                    extract_features(
                        flow
                    )
                )

                vector = (
                    to_ordered_vector(
                        flow_features
                    )
                )

                # -----------------------------
                # SUPERVISED MODELS
                # -----------------------------

                ml_results = (
                    self.detector_registry.predict_all(
                        vector
                    )
                )

                # -----------------------------
                # ANOMALY DETECTOR
                # -----------------------------

                if self.anomaly_detector.loaded:

                    try:

                        anomaly_result = (
                            self.anomaly_detector.score(
                                vector
                            )
                        )

                    except Exception as e:

                        logger.error(
                            f"Anomaly scoring failed: {e}"
                        )

        # ---------------------------------------------------------
        # SIGNATURE ALERTS → ML RESULTS
        # ---------------------------------------------------------

        for sig in signature_alerts:

            ml_results.append(

                {
                    "detector": sig.detector,

                    "prediction": sig.prediction,

                    "confidence": sig.confidence,

                    "model_version": "signature-v1",
                }
            )

        # ---------------------------------------------------------
        # RISK ENGINE
        #
        # IMPORTANT:
        # The original ML result remains untouched.
        #
        # traffic_context is supplied separately so the risk
        # engine can apply contextual validation.
        # ---------------------------------------------------------

        risk = self.risk_engine.evaluate(

            ml_results=ml_results,

            anomaly_result=anomaly_result,

            arp_alerts=arp_alerts,

            dns_alerts=dns_alerts,

            port_scan_alerts=port_scan_alerts,

            traffic_context=traffic_context,
        )

        # ---------------------------------------------------------
        # PREVENTION
        # ---------------------------------------------------------

        prevention = (
            self.prevention_engine.apply(

                risk.decision,

                source_ip=np_pkt.src_ip,

                reason="; ".join(
                    risk.reasons
                ),
            )
        )

        # ---------------------------------------------------------
        # DETECTOR LABEL
        # ---------------------------------------------------------

        detector_label = (

            ",".join(
                risk.contributing_detectors
            )

            if risk.contributing_detectors

            else "none"
        )

        # ---------------------------------------------------------
        # DATABASE
        # ---------------------------------------------------------

        # Build one confidence list containing confidence
        # values from every detector that can contribute
        # to the final event.
        #
        # This fixes the previous problem where a Port Scan,
        # ARP, or DNS event was saved with confidence=0.0
        # simply because there was no supervised ML result.

        detector_confidences = [

            # -------------------------------------------------
            # SUPERVISED ML + SIGNATURE DETECTOR
            # -------------------------------------------------

            r["confidence"]
            for r in ml_results
            if "confidence" in r
        ]

        # ---------------------------------------------------------
        # ARP SPOOFING
        # ---------------------------------------------------------

        detector_confidences.extend(

            a.confidence
            for a in arp_alerts
            if hasattr(a, "confidence")
        )

        # ---------------------------------------------------------
        # DNS SPOOFING
        # ---------------------------------------------------------

        detector_confidences.extend(

            d.confidence
            for d in dns_alerts
            if hasattr(d, "confidence")
        )

        # ---------------------------------------------------------
        # PORT SCAN
        # ---------------------------------------------------------

        detector_confidences.extend(

            p.confidence
            for p in port_scan_alerts
            if hasattr(p, "confidence")
        )

        # ---------------------------------------------------------
        # ANOMALY DETECTOR
        # ---------------------------------------------------------

        if anomaly_result:

            if isinstance(
                anomaly_result,
                dict,
            ):

                anomaly_confidence = (
                    anomaly_result.get(
                        "confidence"
                    )
                )

                if (
                    anomaly_confidence
                    is not None
                ):

                    detector_confidences.append(
                        anomaly_confidence
                    )

        # ---------------------------------------------------------
        # FINAL EVENT CONFIDENCE
        # ---------------------------------------------------------

        event_confidence = max(
            detector_confidences,
            default=0.0,
        )

        # ---------------------------------------------------------
        # SAVE EVENT
        # ---------------------------------------------------------

        event_id = save_event(

            source_ip=np_pkt.src_ip,

            destination_ip=np_pkt.dst_ip,

            source_port=np_pkt.src_port,

            destination_port=np_pkt.dst_port,

            protocol=np_pkt.protocol,

            detector=detector_label,

            prediction=(

                "ATTACK"

                if risk.decision != "ALLOW"

                else "BENIGN"
            ),

            confidence=event_confidence,

            risk_score=risk.risk_score,

            severity=risk.severity,

            reasons=risk.reasons,

            decision=risk.decision,

            prevention_status=(
                prevention.prevention_status
            ),

            raw_features=flow_features,
        )

        # ---------------------------------------------------------
        # RESPONSE
        # ---------------------------------------------------------

        return {

            "event_id": event_id,

            "protocol": np_pkt.protocol,

            "traffic_context": (
                traffic_context.__dict__
                if traffic_context is not None
                else None
            ),

            "ml_results": ml_results,

            "anomaly_result": anomaly_result,

            "arp_alerts": [
                a.__dict__
                for a in arp_alerts
            ],

            "dns_alerts": [
                d.__dict__
                for d in dns_alerts
            ],

            "port_scan_alerts": [
                p.__dict__
                for p in port_scan_alerts
            ],

            "risk_score": risk.risk_score,

            "severity": risk.severity,

            "decision": risk.decision,

            "action": risk.action,

            "reasons": risk.reasons,

            "prevention_status": (
                prevention.prevention_status
            ),
        }

    # -------------------------------------------------------------------
    # MODEL STATUS
    # -------------------------------------------------------------------

    def models_status(self) -> Dict:

        status = (
            self.detector_registry.status_all()
        )

        status["anomaly"] = (
            self.anomaly_detector.status()
        )

        return status