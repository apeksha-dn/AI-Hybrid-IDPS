"""
Hybrid Risk Engine.

Combines:
  - max ML supervised-detector confidence, confidence-margin-dampened
  - anomaly score
  - ARP spoofing alert presence/severity
  - DNS spoofing alert presence/severity
  - port scan alert presence
  - traffic context

into a single risk_score in [0, 100], a severity label, and a
decision/action pair.

Traffic context is used as an additional validation layer.

IMPORTANT:
- Original ML predictions are NOT modified.
- Only the contribution of a specific detector to the final risk score
  can be adjusted when a trusted, narrowly-defined traffic context exists.
- DHCP context currently suppresses ONLY the DoS ML contribution.
- Other detectors and anomaly detection continue contributing normally.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


_SEVERITY_ALERT_FACTOR = {
    "LOW": 0.3,
    "MEDIUM": 0.6,
    "HIGH": 0.85,
    "CRITICAL": 1.0,
}


@dataclass
class RiskResult:
    risk_score: float
    severity: str
    decision: str
    action: str
    reasons: List[str] = field(default_factory=list)
    contributing_detectors: List[str] = field(default_factory=list)


class RiskEngine:
    def __init__(self, config: dict):
        rc = config["risk_engine"]

        self.weights = rc["weights"]

        self.severity_thresholds = rc["severity_thresholds"]

        self.action_policy = rc["action_policy"]

        self.confidence_margin_floor = rc.get(
            "confidence_margin_floor",
            0.5,
        )

    def _margin_adjust(self, confidence: float) -> float:
        """
        Reduce the contribution of ML predictions that are only slightly
        above the 0.5 decision boundary.

        Example with floor=0.5:

            0.51 -> 0.02
            0.75 -> 0.50
            0.95 -> 0.90
            1.00 -> 1.00
        """

        floor = self.confidence_margin_floor

        if floor >= 1.0:
            return 0.0

        return max(
            0.0,
            (confidence - floor) / (1.0 - floor),
        )

    def evaluate(
        self,
        ml_results: Optional[List[Dict]] = None,
        anomaly_result: Optional[Dict] = None,
        arp_alerts: Optional[List] = None,
        dns_alerts: Optional[List] = None,
        port_scan_alerts: Optional[List] = None,
        traffic_context=None,
    ) -> RiskResult:

        ml_results = ml_results or []
        arp_alerts = arp_alerts or []
        dns_alerts = dns_alerts or []
        port_scan_alerts = port_scan_alerts or []

        reasons: List[str] = []
        contributing: List[str] = []

        # ---------------------------------------------------------
        # TRAFFIC CONTEXT
        # ---------------------------------------------------------

        context_name = None

        if traffic_context is not None:
            context_name = getattr(
                traffic_context,
                "context",
                None,
            )

            context_reason = getattr(
                traffic_context,
                "reason",
                None,
            )

            if context_reason:
                reasons.append(
                    f"Traffic context: {context_reason}"
                )

        # ---------------------------------------------------------
        # ML COMPONENT
        # ---------------------------------------------------------

        attack_results = [
            r
            for r in ml_results
            if r.get("prediction") == "ATTACK"
        ]

        ml_component = 0.0

        if attack_results:

            scored = []

            for result in attack_results:

                confidence = float(
                    result.get("confidence", 0.0)
                )

                # Signature alerts are deterministic rules and should
                # not be margin-dampened.
                if result.get("model_version") == "signature-v1":

                    adjusted = confidence

                else:

                    adjusted = self._margin_adjust(
                        confidence
                    )

                scored.append(
                    (
                        adjusted,
                        result,
                    )
                )

            best_adjusted, best = max(
                scored,
                key=lambda x: x[0],
            )

            ml_component = best_adjusted

            detector_name = best.get(
                "detector",
                "unknown",
            )

            confidence = float(
                best.get("confidence", 0.0)
            )

            # -----------------------------------------------------
            # DHCP CONTEXT VALIDATION
            # -----------------------------------------------------
            #
            # DHCP client broadcast traffic can legitimately trigger
            # some network DoS classifiers because of its broadcast
            # characteristics.
            #
            # We preserve the original ML result, but prevent ONLY
            # the DoS detector from contributing to the final risk
            # score when the exact DHCP context has been identified.
            #
            # Other detectors remain active.
            # -----------------------------------------------------

            if (
                context_name == "DHCP_CLIENT_BROADCAST"
                and detector_name == "dos"
                and best.get("model_version") != "signature-v1"
            ):

                ml_component = 0.0

                reasons.append(
                    "DHCP client context suppressed the DoS ML "
                    "contribution to risk; the original ML prediction "
                    "is preserved."
                )

            # -----------------------------------------------------
            # NORMAL ML REASONING
            # -----------------------------------------------------

            elif (
                best.get("model_version") != "signature-v1"
                and best_adjusted < 0.05
            ):

                reasons.append(
                    f"{detector_name.upper()} detector flagged ATTACK "
                    f"at only {confidence * 100:.1f}% confidence "
                    f"(near decision boundary; heavily dampened, "
                    f"needs corroboration to escalate)"
                )

            else:

                reasons.append(
                    f"{detector_name.upper()} detector flagged ATTACK "
                    f"with {confidence * 100:.1f}% confidence"
                )

            # Preserve the detector as a contributor only when it
            # actually contributes to risk.
            if ml_component > 0.0:
                contributing.append(
                    detector_name
                )

        # ---------------------------------------------------------
        # ANOMALY COMPONENT
        # ---------------------------------------------------------

        anomaly_component = 0.0

        if (
            anomaly_result
            and anomaly_result.get("is_anomaly")
        ):

            anomaly_component = float(
                anomaly_result.get(
                    "anomaly_score",
                    0.0,
                )
            )

            reasons.append(
                "Anomaly detector flagged traffic as unusual "
                f"(score={anomaly_component:.2f}). "
                f"{anomaly_result.get('limitation', '')}"
            )

            contributing.append(
                "anomaly"
            )

        # ---------------------------------------------------------
        # ARP COMPONENT
        # ---------------------------------------------------------

        arp_component = 0.0

        if arp_alerts:

            worst = max(
                arp_alerts,
                key=lambda a: _SEVERITY_ALERT_FACTOR.get(
                    a.severity,
                    0.5,
                ),
            )

            arp_component = _SEVERITY_ALERT_FACTOR.get(
                worst.severity,
                0.5,
            )

            reasons.append(
                f"ARP spoofing alert ({worst.severity}): "
                f"{worst.reason}"
            )

            contributing.append(
                "arp_spoofing"
            )

        # ---------------------------------------------------------
        # DNS COMPONENT
        # ---------------------------------------------------------

        dns_component = 0.0

        if dns_alerts:

            worst = max(
                dns_alerts,
                key=lambda a: _SEVERITY_ALERT_FACTOR.get(
                    a.severity,
                    0.5,
                ),
            )

            dns_component = _SEVERITY_ALERT_FACTOR.get(
                worst.severity,
                0.5,
            )

            reasons.append(
                f"DNS spoofing alert ({worst.severity}): "
                f"{worst.reason}"
            )

            contributing.append(
                "dns_spoofing"
            )

        # ---------------------------------------------------------
        # PORT SCAN COMPONENT
        # ---------------------------------------------------------

        port_scan_component = 0.0

        if port_scan_alerts:

            worst = max(
                port_scan_alerts,
                key=lambda a: a.confidence,
            )

            port_scan_component = float(
                worst.confidence
            )

            reasons.append(
                f"Port scan alert: {worst.reason}"
            )

            contributing.append(
                "port_scan"
            )

        # ---------------------------------------------------------
        # FINAL RISK SCORE
        # ---------------------------------------------------------

        raw_score = (
            self.weights["ml_detector"]
            * ml_component

            + self.weights["anomaly"]
            * anomaly_component

            + self.weights["arp_spoofing"]
            * arp_component

            + self.weights["dns_spoofing"]
            * dns_component

            + self.weights.get("port_scan", 0.5)
            * port_scan_component
        )

        risk_score = max(
            0.0,
            min(
                100.0,
                raw_score * 100.0,
            ),
        )

        # ---------------------------------------------------------
        # SEVERITY
        # ---------------------------------------------------------

        severity = self._severity_for_score(
            risk_score
        )

        # ---------------------------------------------------------
        # DECISION / ACTION
        # ---------------------------------------------------------

        policy = self.action_policy.get(
            severity,
            {
                "decision": "ALERT",
                "action": "ALERT",
            },
        )

        # ---------------------------------------------------------
        # NO DETECTION
        # ---------------------------------------------------------

        if not reasons:

            reasons.append(
                "No detector flagged this traffic; "
                "treated as normal."
            )

        return RiskResult(
            risk_score=round(
                risk_score,
                2,
            ),
            severity=severity,
            decision=policy["decision"],
            action=policy["action"],
            reasons=reasons,
            contributing_detectors=contributing,
        )

    def _severity_for_score(
        self,
        score: float,
    ) -> str:
        """
        Select the highest severity threshold that the score meets.
        """

        ordered = sorted(
            self.severity_thresholds.items(),
            key=lambda kv: kv[1],
        )

        chosen = ordered[0][0]

        for label, threshold in ordered:

            if score >= threshold:
                chosen = label

        return chosen