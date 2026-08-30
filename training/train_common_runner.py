"""
Generic supervised-detector training routine, parameterized by attack keywords.
Each train_<attack>.py script is a thin wrapper that calls run_training() with
its own keyword list and output directory - this keeps the leakage-prevention,
splitting, scaling, and model-selection logic in exactly one place.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd

from training.common import (
    PROJECT_ROOT, make_binary_label, cap_majority_class, leakage_safe_split, fit_scaler,
    select_best_model, evaluate_binary, save_detector_artifacts,
)
from feature_engineering.feature_extractor import get_feature_order

PROCESSED_PATH = PROJECT_ROOT / "data" / "processed" / "cic_ids_2017_clean.parquet"


def run_training(detector_name: str, attack_keywords: List[str],
                  model_dir: Path, min_positive_samples: int = 50,
                  small_sample_warning_threshold: int = 100):
    print(f"\n=== Training detector: {detector_name} ===")
    print(f"Attack keywords: {attack_keywords}")

    if not PROCESSED_PATH.exists():
        raise FileNotFoundError(
            f"{PROCESSED_PATH} not found. Run training/prepare_dataset.py first."
        )

    df = pd.read_parquet(PROCESSED_PATH)
    feature_cols = get_feature_order()

    subset = make_binary_label(df, attack_keywords)
    n_pos = int(subset["binary_label"].sum())
    n_neg_before_cap = int((subset["binary_label"] == 0).sum())
    print(f"Dataset for '{detector_name}': {n_pos} attack rows, {n_neg_before_cap} benign rows")

    if n_pos < min_positive_samples:
        raise ValueError(
            f"Only {n_pos} positive samples found for '{detector_name}' "
            f"(keywords={attack_keywords}). Check that the CIC-IDS-2017 CSV "
            f"containing this attack type is present in data/raw/, and that "
            f"the 'Label' column values match the expected keyword substrings."
        )

    # Cap the majority (BENIGN) class - see cap_majority_class() docstring for
    # why this is legitimate class-imbalance handling, not data fabrication.
    subset = cap_majority_class(subset, "binary_label", max_ratio=3.0)
    n_neg_after_cap = int((subset["binary_label"] == 0).sum())
    if n_neg_after_cap < n_neg_before_cap:
        print(f"Capped majority (BENIGN) class: {n_neg_before_cap} -> {n_neg_after_cap} rows "
              f"(3x the {n_pos} attack rows) for computational tractability - "
              f"all rows kept are real, unmodified CIC-IDS-2017 data.")

    train_df, val_df, test_df = leakage_safe_split(subset, "binary_label")
    print(f"Split sizes: train={len(train_df)} val={len(val_df)} test={len(test_df)}")

    scaler = fit_scaler(train_df, feature_cols)

    print("Training candidate models and selecting best on validation F1:")
    model, model_name, val_comparison = select_best_model(
        train_df, val_df, feature_cols, "binary_label", scaler
    )

    X_test = scaler.transform(test_df[feature_cols].values)
    y_test = test_df["binary_label"].values
    test_metrics = evaluate_binary(model, X_test, y_test)
    print(f"Held-out TEST metrics: {test_metrics}")

    dataset_info = {
        "total_rows_considered_before_majority_cap": int(n_pos + n_neg_before_cap),
        "attack_rows": n_pos,
        "benign_rows_before_cap": n_neg_before_cap,
        "benign_rows_after_cap": n_neg_after_cap,
        "train_rows": int(len(train_df)),
        "val_rows": int(len(val_df)),
        "test_rows": int(len(test_df)),
        "attack_keywords": attack_keywords,
    }

    reliability_warning = None
    if n_pos < small_sample_warning_threshold:
        reliability_warning = (
            f"RELIABILITY WARNING: this detector was trained on only {n_pos} real "
            f"positive (attack) samples dataset-wide (CIC-IDS-2017 contains very few "
            f"'{detector_name}' examples). The test metrics below are genuinely "
            f"computed on real held-out data, NOT fabricated - but with only "
            f"{test_metrics['n_positive']} positive samples in the test split, a "
            f"seemingly excellent score (even 100%) is not statistically reliable "
            f"evidence of real-world generalization. Treat this detector's "
            f"predictions with proportionally more skepticism than the others until "
            f"retrained on more attack examples."
        )
        print(f"  {reliability_warning}")

    save_detector_artifacts(
        out_dir=model_dir, model=model, scaler=scaler, feature_cols=feature_cols,
        model_name=model_name, model_version="1.0.0",
        test_metrics=test_metrics, val_comparison=val_comparison, dataset_info=dataset_info,
        reliability_warning=reliability_warning,
    )
    print(f"=== Finished training '{detector_name}' ===\n")
    return test_metrics
