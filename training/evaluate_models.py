"""
Load every trained model's metrics.json and print a consolidated evaluation
report. Does not retrain anything - run after train_*.py scripts.

Usage:
    python training/evaluate_models.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from training.common import PROJECT_ROOT

DETECTOR_NAMES = ["dos", "ddos", "botnet", "bruteforce", "sqli", "anomaly"]


def main():
    print("=" * 70)
    print("AI-Hybrid-IDPS — Model Evaluation Report")
    print("=" * 70)

    any_found = False
    for name in DETECTOR_NAMES:
        metrics_path = PROJECT_ROOT / "models" / name / "metrics.json"
        if not metrics_path.exists():
            print(f"\n[{name.upper()}] NOT TRAINED (no metrics.json found at {metrics_path})")
            continue

        any_found = True
        with open(metrics_path) as f:
            m = json.load(f)

        print(f"\n[{name.upper()}]")
        print(f"  Algorithm: {m.get('algorithm')}")
        print(f"  Model version: {m.get('model_version')}")

        if name == "anomaly":
            print(f"  Held-out benign false positive rate: {m.get('benign_false_positive_rate_on_held_out_benign')}")
            print(f"  Diagnostic attack flag rate: {m.get('diagnostic_attack_flag_rate_unsupervised')}")
        else:
            tm = m.get("test_metrics", {})
            print(f"  Test accuracy:  {tm.get('accuracy')}")
            print(f"  Test precision: {tm.get('precision')}")
            print(f"  Test recall:    {tm.get('recall')}")
            print(f"  Test F1:        {tm.get('f1_score')}")
            print(f"  Test ROC-AUC:   {tm.get('roc_auc')}")
            print(f"  Confusion matrix (rows=true[0,1], cols=pred[0,1]): {tm.get('confusion_matrix')}")
            di = m.get("dataset_info", {})
            print(f"  Dataset: {di.get('attack_rows')} attack rows, "
                  f"{di.get('benign_rows_before_cap')} benign rows before cap -> "
                  f"{di.get('benign_rows_after_cap')} after cap "
                  f"(train={di.get('train_rows')}, val={di.get('val_rows')}, test={di.get('test_rows')})")
            if m.get("reliability_warning"):
                print(f"  *** {m['reliability_warning']} ***")

    if not any_found:
        print("\nNo trained models found. Run training/prepare_dataset.py then the "
              "individual train_*.py scripts first.")

    print("\n" + "=" * 70)


if __name__ == "__main__":
    main()
