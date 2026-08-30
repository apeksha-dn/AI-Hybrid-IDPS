"""
Verifies /models NEVER claims a model is loaded unless it genuinely loaded.
This is a core project requirement: "Do not report a model as loaded unless
it actually loads successfully."
"""
EXPECTED_DETECTORS = {"dos", "ddos", "botnet", "bruteforce", "sqli", "anomaly"}


def test_models_endpoint_structure(models_loaded_status):
    assert set(models_loaded_status.keys()) == EXPECTED_DETECTORS
    for name, status in models_loaded_status.items():
        assert "loaded" in status
        assert "feature_count" in status
        assert isinstance(status["loaded"], bool)
        if not status["loaded"]:
            # An honest system must explain WHY it's not loaded
            assert status.get("load_error") not in (None, ""), (
                f"{name} reports loaded=False but gives no load_error explanation"
            )
            assert status["feature_count"] == 0
        else:
            # If loaded, it must actually report a real feature count matching
            # the canonical 34-feature schema, and metrics must be present.
            assert status["feature_count"] == 34
            assert status.get("metrics") is not None


def test_no_detector_falsely_claims_loaded(models_loaded_status):
    """Cross-check against the filesystem: a detector can only be loaded=True
    if its model.joblib actually exists on disk."""
    import os
    from pathlib import Path
    project_root = Path(__file__).resolve().parent.parent

    for name, status in models_loaded_status.items():
        model_path = project_root / "models" / name / "model.joblib"
        if status["loaded"]:
            assert model_path.exists(), (
                f"{name} reports loaded=True but {model_path} does not exist on disk!"
            )
