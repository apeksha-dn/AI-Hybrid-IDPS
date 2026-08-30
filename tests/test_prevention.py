from unittest.mock import patch

from prevention.prevention_engine import PreventionEngine


def test_allow_decision_skips_prevention(config):
    engine = PreventionEngine(config)
    result = engine.apply("ALLOW", "10.0.0.5", "normal traffic")
    assert result.prevention_status == "SKIPPED"


def test_block_decision_defaults_to_dry_run(config):
    """Core safety requirement: BLOCK must never execute a real action unless
    prevention.mode == 'block' AND prevention.dry_run == False, both explicitly."""
    engine = PreventionEngine(config)
    assert engine.dry_run is True  # default from config.yaml
    result = engine.apply("BLOCK", "10.0.0.5", "confirmed ddos")
    assert result.prevention_status == "DRY_RUN"
    assert "would block" in result.action_taken.lower()


def test_real_block_never_executes_subprocess_unless_explicitly_enabled(config):
    """Even if we simulate mode='block', dry_run=True must still prevent
    _execute_block from ever being called."""
    engine = PreventionEngine(config)
    engine.mode = "block"
    engine.dry_run = True  # still safe

    with patch("subprocess.run") as mock_run:
        result = engine.apply("BLOCK", "10.0.0.5", "test")
        mock_run.assert_not_called()
        assert result.prevention_status == "DRY_RUN"


def test_real_block_executes_only_when_both_gates_disabled(config):
    engine = PreventionEngine(config)
    engine.mode = "block"
    engine.dry_run = False

    with patch("subprocess.run") as mock_run, patch("platform.system", return_value="Windows"):
        mock_run.return_value = None
        result = engine.apply("BLOCK", "10.0.0.5", "confirmed attack")
        mock_run.assert_called_once()
        assert result.prevention_status == "APPLIED"


def test_alert_only_mode_never_blocks(config):
    engine = PreventionEngine(config)
    engine.mode = "alert_only"

    with patch("subprocess.run") as mock_run:
        result = engine.apply("BLOCK", "10.0.0.5", "test")
        mock_run.assert_not_called()
        assert result.prevention_status == "ALERT_ONLY"


def test_already_blocked_source_is_recognized_in_dry_run(config):
    """A source already within its dry-run block window should not be
    re-processed as a brand new block on every subsequent packet."""
    engine = PreventionEngine(config)
    first = engine.apply("BLOCK", "10.0.0.77", "first detection")
    assert first.prevention_status == "DRY_RUN"

    second = engine.apply("BLOCK", "10.0.0.77", "second detection, same source")
    assert second.prevention_status == "ALREADY_BLOCKED"
    assert "already blocked" in second.action_taken.lower()


def test_different_source_not_affected_by_another_ips_block(config):
    engine = PreventionEngine(config)
    engine.apply("BLOCK", "10.0.0.77", "attacker A")
    result = engine.apply("BLOCK", "10.0.0.88", "attacker B, unrelated")
    assert result.prevention_status == "DRY_RUN"  # not ALREADY_BLOCKED - different source


def test_block_expires_after_duration(config):
    engine = PreventionEngine(config)
    engine.block_duration = 0.05  # 50ms for a fast test
    engine.apply("BLOCK", "10.0.0.99", "test")
    assert engine.is_blocked("10.0.0.99") is True

    import time
    time.sleep(0.1)
    assert engine.is_blocked("10.0.0.99") is False

    # After expiry, a new BLOCK decision should be treated as fresh, not ALREADY_BLOCKED
    result = engine.apply("BLOCK", "10.0.0.99", "re-detected after expiry")
    assert result.prevention_status == "DRY_RUN"


def test_already_blocked_never_calls_subprocess_even_in_real_mode(config):
    """Even with real blocking enabled, a source already blocked must not
    trigger a second firewall command."""
    engine = PreventionEngine(config)
    engine.mode = "block"
    engine.dry_run = False

    with patch("subprocess.run") as mock_run, patch("platform.system", return_value="Windows"):
        mock_run.return_value = None
        first = engine.apply("BLOCK", "10.0.0.50", "first")
        assert first.prevention_status == "APPLIED"
        mock_run.assert_called_once()

        mock_run.reset_mock()
        second = engine.apply("BLOCK", "10.0.0.50", "second, same source, still blocked")
        assert second.prevention_status == "ALREADY_BLOCKED"
        mock_run.assert_not_called()


def test_status_reports_currently_blocked_ips(config):
    engine = PreventionEngine(config)
    engine.apply("BLOCK", "10.0.0.201", "test")
    status = engine.status()
    assert "10.0.0.201" in status["currently_blocked_ips"]
    assert status["currently_blocked_count"] == 1
