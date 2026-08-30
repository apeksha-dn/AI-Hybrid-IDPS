"""
Validates every trained model: does it exist, does it load, does its feature
list match the canonical schema, is preprocessing available.

Usage:
    python scripts/validate_models.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.settings import get_config
from detection.ml_detector import DetectorRegistry
from detection.anomaly_detector import AnomalyDetector


def main():
    print("=" * 70)
    print("AI-Hybrid-IDPS — Model Validation")
    print("=" * 70)

    config = get_config()
    registry = DetectorRegistry(config)

    all_ok = True

    print("\nSupervised detectors:")
    for name, detector in registry.detectors.items():
        status = detector.status()
        ok = status["loaded"]
        all_ok &= ok
        print(f"  [{'OK' if ok else 'NOT LOADED'}] {name}")
        print(f"      model file:        {detector.model_path} (exists={detector.model_path.exists()})")
        print(f"      feature file:      {detector.features_path} (exists={detector.features_path.exists()})")
        print(f"      preprocessing:     {detector.preprocessing_path} (exists={detector.preprocessing_path.exists()})")
        print(f"      feature count:     {status['feature_count']}")
        if not ok:
            print(f"      load error:        {status['load_error']}")

    print("\nAnomaly detector:")
    anomaly_spec = config["models"]["detectors"]["anomaly"]
    anomaly = AnomalyDetector(
        model_dir=anomaly_spec["dir"], model_file=anomaly_spec["model_file"],
        features_file=anomaly_spec["features_file"], preprocessing_file=anomaly_spec["preprocessing_file"],
        metrics_file=anomaly_spec["metrics_file"],
    )
    status = anomaly.status()
    all_ok &= status["loaded"]
    print(f"  [{'OK' if status['loaded'] else 'NOT LOADED'}] anomaly")
    print(f"      feature count: {status['feature_count']}")
    if not status["loaded"]:
        print(f"      load error: {status['load_error']}")

    print("\n" + "=" * 70)
    if all_ok:
        print("RESULT: All models loaded successfully.")
    else:
        print("RESULT: Some models are not trained/loaded yet.")
        print("Run training/prepare_dataset.py then the train_*.py scripts "
              "after placing the CIC-IDS-2017 CSVs in data/raw/.")
    print("=" * 70)

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
