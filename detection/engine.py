"""
HybridDetectionEngine - the orchestrator described in the architecture diagram.

Wires together: flow tracking -> feature extraction -> signature rules ->
ML detectors -> anomaly detector -> ARP/DNS spoof detectors -> risk engine ->
prevention -> event storage.

This is instantiated once at API startup and reused across requests.
"""
from __future__ import annotations

import logging
from typing import Dict, List, Optional

from config.settings import get_config
from feature_engineering.packet_normalizer import NormalizedPacket, normalize_dict_packet
from feature_engineering.flow_tracker import FlowTracker
from feature_engineering.feature_extractor import extract_features, to_ordered_vector, get_feature_order
from detection.ml_detector import DetectorRegistry
from detection.anomaly_detector import AnomalyDetector
from detection.arp_detector import ArpSpoofDetector
from detection.dns_detector import DnsSpoofDetector
from detection.signature_detector import SignatureDetector
from detection.port_scan_detector import PortScanDetector
from detection.risk_engine import RiskEngine
from prevention.prevention_engine import PreventionEngine
from database.db import save_event, save_spoofing_alert

logger = logging.getLogger("idps.engine")


class HybridDetectionEngine:
    def __init__(self, config: Optional[dict] = None):
        self.config = config or get_config()

        self.flow_tracker = FlowTracker(
            idle_timeout=self.config["features"]["flow_timeout_seconds"],
            hard_timeout=self.config["features"]["flow_active_timeout_seconds"],
        )
        self.detector_registry = DetectorRegistry(self.config)

        anomaly_spec = self.config["models"]["detectors"]["anomaly"]
        self.anomaly_detector = AnomalyDetector(
            model_dir=anomaly_spec["dir"],
            model_file=anomaly_spec["model_file"],
            features_file=anomaly_spec["features_file"],
            preprocessing_file=anomaly_spec["preprocessing_file"],
            metrics_file=anomaly_spec["metrics_file"],
        )

        arp_cfg = self.config["arp_detection"]
        self.arp_detector = ArpSpoofDetector(
            gateway_ip=arp_cfg.get("gateway_ip"),
            gateway_mac=arp_cfg.get("gateway_mac"),
            max_macs_per_ip=arp_cfg.get("max_macs_per_ip", 1),
        )

        dns_cfg = self.config["dns_detection"]
        self.dns_detector = DnsSpoofDetector(
            pending_ttl=dns_cfg.get("pending_query_ttl_seconds", 10),
            trusted_servers=dns_cfg.get("trusted_dns_servers", []),
        )

        self.signature_detector = SignatureDetector()
        self.port_scan_detector = PortScanDetector()
        self.risk_engine = RiskEngine(self.config)
        self.prevention_engine = PreventionEngine(self.config)

        logger.info("HybridDetectionEngine initialized")

    # -------------------------------------------------------------------
    # /detect - manual feature vector testing
    # -------------------------------------------------------------------
    def detect_from_features(self, features: Dict[str, float]) -> Dict:
        vector = to_ordered_vector(features)

        ml_results = self.detector_registry.predict_all(vector)

        anomaly_result = None
        if self.anomaly_detector.loaded:
            try:
                anomaly_result = self.anomaly_detector.score(vector)
            except Exception as e:
                logger.error(f"Anomaly scoring failed: {e}")

        risk = self.risk_engine.evaluate(ml_results=ml_results, anomaly_result=anomaly_result)
        prevention = self.prevention_engine.apply(risk.decision, source_ip=None, reason="; ".join(risk.reasons))

        detector_label = ",".join(risk.contributing_detectors) if risk.contributing_detectors else "none"

        event_id = save_event(
            source_ip=None, destination_ip=None, source_port=None,
            destination_port=int(features.get("destination_port", 0)) or None,
            protocol=None,
            detector=detector_label,
            prediction="ATTACK" if risk.decision != "ALLOW" else "BENIGN",
            confidence=max([r["confidence"] for r in ml_results], default=0.0),
            risk_score=risk.risk_score,
            severity=risk.severity,
            reasons=risk.reasons,
            decision=risk.decision,
            prevention_status=prevention.prevention_status,
            raw_features=features,
        )

        return {
            "event_id": event_id,
            "ml_results": ml_results,
            "anomaly_result": anomaly_result,
            "risk_score": risk.risk_score,
            "severity": risk.severity,
            "decision": risk.decision,
            "action": risk.action,
            "reasons": risk.reasons,
            "prevention_status": prevention.prevention_status,
        }

    # -------------------------------------------------------------------
    # /packet/detect - full pipeline from a normalized packet
    # -------------------------------------------------------------------
    def detect_from_packet(self, packet_dict: Dict) -> Dict:
        np_pkt: NormalizedPacket = normalize_dict_packet(packet_dict)

        arp_alerts = self.arp_detector.process(np_pkt)
        dns_alerts = self.dns_detector.process(np_pkt)

        for a in arp_alerts:
            save_spoofing_alert(
                attack_type=a.attack_type, source_ip=a.source_ip, source_mac=a.source_mac,
                affected_ip=a.affected_ip, observed_mac=a.observed_mac, previous_mac=a.previous_mac,
                severity=a.severity, reason=a.reason,
            )
        for d in dns_alerts:
            save_spoofing_alert(
                attack_type=d.attack_type, source_ip=d.source_ip, dns_query=d.dns_query,
                dns_expected=d.dns_expected, dns_observed=d.dns_observed,
                severity=d.severity, reason=d.reason,
            )

        ml_results: List[Dict] = []
        anomaly_result = None
        signature_alerts = []
        port_scan_alerts = []
        flow_features = None

        has_ip = np_pkt.src_ip is not None and np_pkt.dst_ip is not None
        if has_ip:
            flow = self.flow_tracker.update(np_pkt)
            signature_alerts = self.signature_detector.evaluate(flow)

            if np_pkt.dst_port is not None:
                port_scan_alerts = self.port_scan_detector.observe(
                    np_pkt.src_ip, np_pkt.dst_ip, np_pkt.dst_port, timestamp=np_pkt.timestamp
                )

            # Only run ML once we have enough packets for meaningful flow stats
            if flow.total_packets >= 2:
                flow_features = extract_features(flow)
                vector = to_ordered_vector(flow_features)

                ml_results = self.detector_registry.predict_all(vector)
                if self.anomaly_detector.loaded:
                    try:
                        anomaly_result = self.anomaly_detector.score(vector)
                    except Exception as e:
                        logger.error(f"Anomaly scoring failed: {e}")

        # Fold signature alerts into the ml_results list (lower-confidence, complementary)
        for sig in signature_alerts:
            ml_results.append({
                "detector": sig.detector,
                "prediction": sig.prediction,
                "confidence": sig.confidence,
                "model_version": "signature-v1",
            })

        risk = self.risk_engine.evaluate(
            ml_results=ml_results, anomaly_result=anomaly_result,
            arp_alerts=arp_alerts, dns_alerts=dns_alerts, port_scan_alerts=port_scan_alerts,
        )
        prevention = self.prevention_engine.apply(
            risk.decision, source_ip=np_pkt.src_ip, reason="; ".join(risk.reasons)
        )

        detector_label = ",".join(risk.contributing_detectors) if risk.contributing_detectors else "none"

        event_id = save_event(
            source_ip=np_pkt.src_ip, destination_ip=np_pkt.dst_ip,
            source_port=np_pkt.src_port, destination_port=np_pkt.dst_port,
            protocol=np_pkt.protocol,
            detector=detector_label,
            prediction="ATTACK" if risk.decision != "ALLOW" else "BENIGN",
            confidence=max([r["confidence"] for r in ml_results], default=0.0),
            risk_score=risk.risk_score,
            severity=risk.severity,
            reasons=risk.reasons,
            decision=risk.decision,
            prevention_status=prevention.prevention_status,
            raw_features=flow_features,
        )

        return {
            "event_id": event_id,
            "protocol": np_pkt.protocol,
            "ml_results": ml_results,
            "anomaly_result": anomaly_result,
            "arp_alerts": [a.__dict__ for a in arp_alerts],
            "dns_alerts": [d.__dict__ for d in dns_alerts],
            "port_scan_alerts": [p.__dict__ for p in port_scan_alerts],
            "risk_score": risk.risk_score,
            "severity": risk.severity,
            "decision": risk.decision,
            "action": risk.action,
            "reasons": risk.reasons,
            "prevention_status": prevention.prevention_status,
        }

    def models_status(self) -> Dict:
        status = self.detector_registry.status_all()
        status["anomaly"] = self.anomaly_detector.status()
        return status
