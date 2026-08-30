"""
Hybrid Risk Engine.

Combines:
  - max ML supervised-detector confidence, CONFIDENCE-MARGIN-DAMPENED (weighted)
  - anomaly score (weighted)
  - ARP spoofing alert presence/severity (weighted)
  - DNS spoofing alert presence/severity (weighted)
  - port scan alert presence (weighted)

into a single risk_score in [0, 100], a severity label, and a decision/action
pair. All weights and thresholds come from config.yaml -> risk_engine, so the
scoring is documented and tunable rather than arbitrary magic numbers in code.

CONFIDENCE-MARGIN DAMPENING (why a bare 51% prediction can't alone escalate):
  A classifier's predict_proba output near 0.5 reflects genuine uncertainty,
  not a confident attack call. Before weighting, ML confidence is rescaled:

      adjusted = max(0, (confidence - confidence_margin_floor) / (1 - confidence_margin_floor))

  With the default floor of 0.5: confidence 0.51 -> adjusted ~0.02 (contributes
  almost nothing); confidence 0.97 -> adjusted ~0.94 (contributes strongly).
  This means a single barely-over-the-line prediction cannot, by itself,
  produce a HIGH/CRITICAL severity - it needs either much higher confidence
  or corroboration from another detector (anomaly, ARP, DNS, port scan).

SCORING FORMULA (see config.yaml risk_engine.weights):
  risk_score = 100 * clip(
      w_ml       * margin_adjust(max_ml_confidence)
    + w_anomaly  * anomaly_score
    + w_arp      * arp_alert_factor       (severity-scaled 0.3/0.6/0.85/1.0)
    + w_dns      * dns_alert_factor       (severity-scaled 0.3/0.6/0.85/1.0)
    + w_port_scan* port_scan_factor       (present/absent, confidence-scaled)
  , 0, 1)

SEVERITY: risk_score is mapped to the highest threshold in
  risk_engine.severity_thresholds that it meets or exceeds.

DECISION / ACTION: looked up directly from risk_engine.action_policy[severity].
This is a deterministic, auditable policy table - not a second independent
threshold - so severity and decision/action can never disagree with each other.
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
        self.severity_thresholds = rc["severity_thresholds"]   # e.g. {NORMAL:0, LOW:20, ...}
        self.action_policy = rc["action_policy"]                # severity -> {decision, action}
        self.confidence_margin_floor = rc.get("confidence_margin_floor", 0.5)

    def _margin_adjust(self, confidence: float) -> float:
        floor = self.confidence_margin_floor
        if floor >= 1.0:
            return 0.0
        return max(0.0, (confidence - floor) / (1.0 - floor))

    def evaluate(
        self,
        ml_results: Optional[List[Dict]] = None,
        anomaly_result: Optional[Dict] = None,
        arp_alerts: Optional[List] = None,
        dns_alerts: Optional[List] = None,
        port_scan_alerts: Optional[List] = None,
    ) -> RiskResult:
        ml_results = ml_results or []
        arp_alerts = arp_alerts or []
        dns_alerts = dns_alerts or []
        port_scan_alerts = port_scan_alerts or []

        reasons: List[str] = []
        contributing: List[str] = []

        attack_results = [r for r in ml_results if r.get("prediction") == "ATTACK"]

        # --- ML component: max confidence among detectors that flagged ATTACK,
        #     dampened near the 0.5 decision boundary for genuine statistical
        #     classifiers (see module docstring). Signature/rule-based alerts
        #     (model_version == "signature-v1") are deterministic rule firings,
        #     not classifier probabilities near a decision boundary, so their
        #     confidence is NOT margin-dampened - only true ML predict_proba
        #     outputs are.
        ml_component = 0.0
        if attack_results:
            scored = []
            for r in attack_results:
                if r.get("model_version") == "signature-v1":
                    adjusted = r["confidence"]
                else:
                    adjusted = self._margin_adjust(r["confidence"])
                scored.append((adjusted, r))

            best_adjusted, best = max(scored, key=lambda x: x[0])
            ml_component = best_adjusted
            if best.get("model_version") != "signature-v1" and best_adjusted < 0.05:
                reasons.append(
                    f"{best['detector'].upper()} detector flagged ATTACK at only "
                    f"{best['confidence']*100:.1f}% confidence (near decision boundary; "
                    f"heavily dampened, needs corroboration to escalate)"
                )
            else:
                reasons.append(
                    f"{best['detector'].upper()} detector flagged ATTACK with "
                    f"{best['confidence']*100:.1f}% confidence"
                )
            contributing.append(best["detector"])

        # --- Anomaly component ---
        anomaly_component = 0.0
        if anomaly_result and anomaly_result.get("is_anomaly"):
            anomaly_component = anomaly_result.get("anomaly_score", 0.0)
            reasons.append(
                f"Anomaly detector flagged traffic as unusual (score={anomaly_component:.2f}). "
                f"{anomaly_result.get('limitation', '')}"
            )
            contributing.append("anomaly")

        # --- ARP component ---
        arp_component = 0.0
        if arp_alerts:
            worst = max(arp_alerts, key=lambda a: _SEVERITY_ALERT_FACTOR.get(a.severity, 0.5))
            arp_component = _SEVERITY_ALERT_FACTOR.get(worst.severity, 0.5)
            reasons.append(f"ARP spoofing alert ({worst.severity}): {worst.reason}")
            contributing.append("arp_spoofing")

        # --- DNS component ---
        dns_component = 0.0
        if dns_alerts:
            worst = max(dns_alerts, key=lambda a: _SEVERITY_ALERT_FACTOR.get(a.severity, 0.5))
            dns_component = _SEVERITY_ALERT_FACTOR.get(worst.severity, 0.5)
            reasons.append(f"DNS spoofing alert ({worst.severity}): {worst.reason}")
            contributing.append("dns_spoofing")

        # --- Port scan component ---
        port_scan_component = 0.0
        if port_scan_alerts:
            worst = max(port_scan_alerts, key=lambda a: a.confidence)
            port_scan_component = worst.confidence
            reasons.append(f"Port scan alert: {worst.reason}")
            contributing.append("port_scan")

        raw_score = (
            self.weights["ml_detector"] * ml_component
            + self.weights["anomaly"] * anomaly_component
            + self.weights["arp_spoofing"] * arp_component
            + self.weights["dns_spoofing"] * dns_component
            + self.weights.get("port_scan", 0.5) * port_scan_component
        )
        risk_score = max(0.0, min(100.0, raw_score * 100.0))

        severity = self._severity_for_score(risk_score)
        policy = self.action_policy.get(severity, {"decision": "ALERT", "action": "ALERT"})

        if not reasons:
            reasons.append("No detector flagged this traffic; treated as normal.")

        return RiskResult(
            risk_score=round(risk_score, 2),
            severity=severity,
            decision=policy["decision"],
            action=policy["action"],
            reasons=reasons,
            contributing_detectors=contributing,
        )

    def _severity_for_score(self, score: float) -> str:
        # thresholds sorted ascending; pick the highest one score meets/exceeds
        ordered = sorted(self.severity_thresholds.items(), key=lambda kv: kv[1])
        chosen = ordered[0][0]
        for label, threshold in ordered:
            if score >= threshold:
                chosen = label
        return chosen
