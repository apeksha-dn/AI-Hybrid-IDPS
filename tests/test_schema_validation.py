"""
Phase 4 requirement: automated validation so a model cannot silently receive
incorrectly ordered features. These tests deliberately construct a mismatched
model artifact on disk and confirm the loader refuses it - loudly, not silently.
"""
import json
import joblib
import numpy as np
import pytest
from sklearn.ensemble import RandomForestClassifier

from detection.ml_detector import MLDetector
from detection.anomaly_detector import AnomalyDetector
from feature_engineering.feature_extractor import get_feature_order


def _train_dummy_classifier(n_features):
    X = np.random.rand(50, n_features)
    y = np.random.randint(0, 2, 50)
    clf = RandomForestClassifier(n_estimators=5, random_state=0)
    clf.fit(X, y)
    return clf


def test_model_with_wrong_feature_count_refuses_to_load(tmp_path):
    """A model trained on the wrong number of features must never load -
    predicting with it would silently misalign every feature position."""
    model_dir = tmp_path / "bad_detector"
    model_dir.mkdir()

    wrong_feature_count = len(get_feature_order()) - 5
    clf = _train_dummy_classifier(wrong_feature_count)
    joblib.dump(clf, model_dir / "model.joblib")

    with open(model_dir / "feature_names.json", "w") as f:
        json.dump({
            "feature_names": get_feature_order()[:wrong_feature_count],
            "model_version": "bad-1.0",
        }, f)

    detector = MLDetector(
        name="bad_detector", model_dir=str(model_dir),
        model_file="model.joblib", features_file="feature_names.json",
        preprocessing_file="preprocessing.joblib", metrics_file="metrics.json",
    )

    assert detector.loaded is False
    assert "mismatch" in detector.load_error.lower()

    with pytest.raises(RuntimeError):
        detector.predict([0.0] * len(get_feature_order()))


def test_model_with_reordered_features_refuses_to_load(tmp_path):
    """A model whose feature_names.json lists the SAME 34 features but in a
    DIFFERENT order must be rejected - same set, wrong order, is exactly the
    silent-misalignment failure mode this check exists to prevent."""
    model_dir = tmp_path / "reordered_detector"
    model_dir.mkdir()

    correct_order = get_feature_order()
    shuffled_order = correct_order[::-1]  # same 34 features, reversed order

    clf = _train_dummy_classifier(len(correct_order))
    joblib.dump(clf, model_dir / "model.joblib")

    with open(model_dir / "feature_names.json", "w") as f:
        json.dump({"feature_names": shuffled_order, "model_version": "reordered-1.0"}, f)

    detector = MLDetector(
        name="reordered_detector", model_dir=str(model_dir),
        model_file="model.joblib", features_file="feature_names.json",
        preprocessing_file="preprocessing.joblib", metrics_file="metrics.json",
    )

    assert detector.loaded is False
    assert "mismatch" in detector.load_error.lower()


def test_model_with_correct_matching_schema_loads_successfully(tmp_path):
    """Sanity check: a properly-ordered, correctly-sized model DOES load -
    confirming the above tests fail for the reason we think, not because
    every model fails."""
    model_dir = tmp_path / "good_detector"
    model_dir.mkdir()

    correct_order = get_feature_order()
    clf = _train_dummy_classifier(len(correct_order))
    joblib.dump(clf, model_dir / "model.joblib")

    with open(model_dir / "feature_names.json", "w") as f:
        json.dump({"feature_names": correct_order, "model_version": "good-1.0"}, f)

    detector = MLDetector(
        name="good_detector", model_dir=str(model_dir),
        model_file="model.joblib", features_file="feature_names.json",
        preprocessing_file="preprocessing.joblib", metrics_file="metrics.json",
    )

    assert detector.loaded is True
    result = detector.predict([0.5] * len(correct_order))
    assert result["prediction"] in ("ATTACK", "BENIGN")


def test_anomaly_detector_also_enforces_schema_match(tmp_path):
    """The same protection must apply to the anomaly detector, not just
    supervised detectors."""
    from sklearn.ensemble import IsolationForest

    model_dir = tmp_path / "bad_anomaly"
    model_dir.mkdir()

    wrong_order = get_feature_order()[:-3]  # missing 3 features
    X = np.random.rand(50, len(wrong_order))
    model = IsolationForest(n_estimators=10, random_state=0).fit(X)
    joblib.dump(model, model_dir / "model.joblib")

    with open(model_dir / "feature_names.json", "w") as f:
        json.dump({"feature_names": wrong_order, "model_version": "bad-anomaly-1.0"}, f)

    detector = AnomalyDetector(
        model_dir=str(model_dir), model_file="model.joblib",
        features_file="feature_names.json", preprocessing_file="preprocessing.joblib",
        metrics_file="metrics.json",
    )

    assert detector.loaded is False
    assert "mismatch" in detector.load_error.lower()
