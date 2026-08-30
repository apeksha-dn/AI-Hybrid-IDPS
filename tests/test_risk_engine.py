from detection.risk_engine import RiskEngine
from detection.arp_detector import ArpAlert
from detection.dns_detector import DnsAlert


def test_no_signals_is_normal(config):
    engine = RiskEngine(config)
    r = engine.evaluate()
    assert r.risk_score == 0.0
    assert r.severity == "NORMAL"
    assert r.decision == "ALLOW"


def test_high_confidence_ml_attack_blocks(config):
    engine = RiskEngine(config)
    r = engine.evaluate(ml_results=[{"detector": "ddos", "prediction": "ATTACK", "confidence": 0.97}])
    assert r.risk_score > 0
    assert r.decision in ("ALERT", "BLOCK")
    assert any("DDOS" in reason for reason in r.reasons)


def test_weak_ml_confidence_does_not_block(config):
    engine = RiskEngine(config)
    r = engine.evaluate(ml_results=[{"detector": "sqli", "prediction": "ATTACK", "confidence": 0.55}])
    assert r.decision != "BLOCK"


def test_critical_arp_alert_contributes_risk(config):
    engine = RiskEngine(config)
    alert = ArpAlert(severity="CRITICAL", reason="Gateway MAC mismatch", source_ip="10.0.0.1")
    r = engine.evaluate(arp_alerts=[alert])
    assert r.risk_score > 0
    assert "arp_spoofing" in r.contributing_detectors


def test_combined_signals_increase_risk_beyond_any_single_signal(config):
    engine = RiskEngine(config)
    alert = ArpAlert(severity="CRITICAL", reason="Gateway MAC mismatch", source_ip="10.0.0.1")

    ml_only = engine.evaluate(ml_results=[{"detector": "dos", "prediction": "ATTACK", "confidence": 0.8}])
    combined = engine.evaluate(
        ml_results=[{"detector": "dos", "prediction": "ATTACK", "confidence": 0.8}],
        arp_alerts=[alert],
    )
    assert combined.risk_score > ml_only.risk_score
    assert combined.risk_score <= 100.0


def test_severity_thresholds_are_monotonic(config):
    engine = RiskEngine(config)
    scores_and_expected_order = []
    for conf in [0.1, 0.4, 0.7, 0.95]:
        r = engine.evaluate(ml_results=[{"detector": "dos", "prediction": "ATTACK", "confidence": conf, "model_version": "1.0.0"}])
        scores_and_expected_order.append(r.risk_score)
    assert scores_and_expected_order == sorted(scores_and_expected_order)


def test_bare_51_percent_ml_confidence_cannot_alone_become_serious(config):
    """Core Phase 6 requirement: a genuine ML classifier prediction barely
    over its 0.5 decision boundary must not, by itself, produce a serious
    attack classification. Confidence-margin dampening (see risk_engine.py
    docstring) rescales confidence near 0.5 down to near-zero contribution."""
    engine = RiskEngine(config)
    r = engine.evaluate(ml_results=[{"detector": "dos", "prediction": "ATTACK", "confidence": 0.51, "model_version": "1.0.0"}])
    assert r.severity in ("NORMAL", "LOW")
    assert r.decision == "ALLOW"
    assert r.action in ("ALLOW", "ALLOW_LOG")


def test_high_ml_confidence_can_reach_block_alone(config):
    """The flip side: a genuinely confident ML prediction (not near the
    boundary) CAN escalate to BLOCK on its own - dampening only suppresses
    boundary-adjacent uncertainty, not real confidence."""
    engine = RiskEngine(config)
    r = engine.evaluate(ml_results=[{"detector": "ddos", "prediction": "ATTACK", "confidence": 0.97, "model_version": "1.0.0"}])
    assert r.severity in ("HIGH", "CRITICAL")
    assert r.decision == "BLOCK"


def test_signature_based_alerts_are_not_margin_dampened(config):
    """Signature/rule-based detectors (model_version == 'signature-v1') are
    deterministic pattern matches, not classifier probabilities near a
    boundary - their fixed confidence should NOT be margin-dampened."""
    engine = RiskEngine(config)
    r = engine.evaluate(ml_results=[{
        "detector": "dos_signature", "prediction": "ATTACK", "confidence": 0.65, "model_version": "signature-v1",
    }])
    assert r.severity == "MEDIUM"
    assert r.decision == "ALERT"
    assert r.action == "ALERT"


def test_action_policy_matches_required_severity_mapping(config):
    """Locks in the exact required policy:
    NORMAL->ALLOW, LOW->ALLOW/LOG, MEDIUM->ALERT, HIGH->BLOCK, CRITICAL->BLOCK+ALERT."""
    engine = RiskEngine(config)
    expected = {
        "NORMAL": ("ALLOW", "ALLOW"),
        "LOW": ("ALLOW", "ALLOW_LOG"),
        "MEDIUM": ("ALERT", "ALERT"),
        "HIGH": ("BLOCK", "BLOCK"),
        "CRITICAL": ("BLOCK", "BLOCK_ALERT"),
    }
    for severity, (decision, action) in expected.items():
        policy = engine.action_policy[severity]
        assert policy["decision"] == decision
        assert policy["action"] == action


def test_port_scan_alert_contributes_to_risk(config):
    from detection.port_scan_detector import PortScanAlert
    engine = RiskEngine(config)
    alert = PortScanAlert(source_ip="1.2.3.4", confidence=0.7, reason="test scan")
    r = engine.evaluate(port_scan_alerts=[alert])
    assert r.risk_score > 0
    assert "port_scan" in r.contributing_detectors
