"""
Train the unsupervised anomaly detector.

Trains an IsolationForest on BENIGN traffic only, so it learns the shape of
"normal" and can flag traffic that deviates from it - including attack types
that have no dedicated supervised detector.

Usage:
    python training/train_anomaly.py

LIMITATION (see detection/anomaly_detector.py and LIMITATIONS.md):
This cannot guarantee detection of all zero-day attacks. It flags statistical
deviation from learned-normal traffic, which is a heuristic, not a guarantee.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from training.common import PROJECT_ROOT
from feature_engineering.feature_extractor import get_feature_order

PROCESSED_PATH = PROJECT_ROOT / "data" / "processed" / "cic_ids_2017_clean.parquet"
MODEL_DIR = PROJECT_ROOT / "models" / "anomaly"


def main():
    print("\n=== Training detector: anomaly (IsolationForest) ===")

    if not PROCESSED_PATH.exists():
        raise FileNotFoundError(f"{PROCESSED_PATH} not found. Run training/prepare_dataset.py first.")

    df = pd.read_parquet(PROCESSED_PATH)
    feature_cols = get_feature_order()

    benign = df[df["label"].astype(str).str.lower().str.contains("benign")].copy()
    print(f"Benign rows available for anomaly training: {len(benign)}")
    if len(benign) < 200:
        raise ValueError(
            f"Only {len(benign)} benign rows found - not enough to train a "
            f"meaningful anomaly baseline. Check data/raw/ contains benign traffic."
        )

    attack = df[~df.index.isin(benign.index)].copy()

    train_df, val_benign_df = train_test_split(benign, test_size=0.2, random_state=42)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(train_df[feature_cols].values)

    # contamination is set low since training data is (approximately) all-benign;
    # it controls the expected proportion of "outliers" in the training set itself.
    model = IsolationForest(
        n_estimators=200, contamination=0.02, random_state=42, n_jobs=-1
    )
    model.fit(X_train)

    # Validate: on held-out benign, we expect a LOW false-positive (outlier) rate.
    X_val_benign = scaler.transform(val_benign_df[feature_cols].values)
    val_benign_preds = model.predict(X_val_benign)
    benign_false_positive_rate = float((val_benign_preds == -1).mean())

    # On a sample of known attack rows (if any), we expect a HIGHER outlier rate
    # -- this is diagnostic only; the anomaly detector is not trained on labels.
    attack_flag_rate = None
    if len(attack) > 0:
        sample_attack = attack.sample(min(len(attack), 5000), random_state=42)
        X_attack = scaler.transform(sample_attack[feature_cols].values)
        attack_preds = model.predict(X_attack)
        attack_flag_rate = float((attack_preds == -1).mean())

    metrics = {
        "model_version": "1.0.0",
        "algorithm": "IsolationForest",
        "benign_false_positive_rate_on_held_out_benign": benign_false_positive_rate,
        "diagnostic_attack_flag_rate_unsupervised": attack_flag_rate,
        "n_train_benign_rows": int(len(train_df)),
        "n_val_benign_rows": int(len(val_benign_df)),
        "limitation": (
            "The anomaly detector can identify traffic that differs significantly "
            "from learned normal behavior and may help flag previously unseen "
            "attacks. It cannot guarantee detection of all zero-day attacks."
        ),
    }
    print(f"Held-out benign false positive rate: {benign_false_positive_rate:.4f}")
    if attack_flag_rate is not None:
        print(f"Diagnostic: unsupervised flag rate on known attack sample: {attack_flag_rate:.4f}")

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_DIR / "model.joblib")
    joblib.dump(scaler, MODEL_DIR / "preprocessing.joblib")
    with open(MODEL_DIR / "feature_names.json", "w") as f:
        json.dump({"feature_names": feature_cols, "model_version": "1.0.0", "algorithm": "IsolationForest"}, f, indent=2)
    with open(MODEL_DIR / "metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)

    print(f"Saved anomaly detector artifacts to {MODEL_DIR}")
    print("=== Finished training anomaly detector ===\n")


if __name__ == "__main__":
    main()
