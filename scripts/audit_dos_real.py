import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

from training.common import load_and_map_csv, clean_dataframe
from feature_engineering.feature_extractor import get_feature_order


DATASET = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "Wednesday-workingHours.pcap_ISCX.csv"
)

MODEL_DIR = PROJECT_ROOT / "models" / "dos"


print("=" * 70)
print("REAL CIC-IDS2017 DoS ACCURACY AUDIT")
print("=" * 70)

print("\nLoading real CIC-IDS2017 data...")
df = load_and_map_csv(DATASET)

print(f"Rows loaded: {len(df):,}")

df = clean_dataframe(df)

print(f"Rows after cleaning: {len(df):,}")

labels = df["label"].astype(str).str.strip()

# Keep only BENIGN and the real DoS rows.
is_dos = labels.str.lower().str.startswith("dos ")
is_benign = labels.str.lower().eq("benign")

mask = is_benign | is_dos

df = df.loc[mask].copy()

labels = df["label"].astype(str).str.strip()

y_true = labels.str.lower().str.startswith("dos ").astype(int).values

print("\nActual class distribution:")
print(f"  BENIGN : {(y_true == 0).sum():,}")
print(f"  DoS    : {(y_true == 1).sum():,}")

feature_cols = get_feature_order()

print("\nLoading saved DoS model...")
model = joblib.load(MODEL_DIR / "model.joblib")
scaler = joblib.load(MODEL_DIR / "preprocessing.joblib")

X = scaler.transform(df[feature_cols].values)

print("Running predictions...")
y_pred = model.predict(X)

cm = confusion_matrix(y_true, y_pred)

tn, fp, fn, tp = cm.ravel()

accuracy = accuracy_score(y_true, y_pred)
precision = precision_score(y_true, y_pred, zero_division=0)
recall = recall_score(y_true, y_pred, zero_division=0)
f1 = f1_score(y_true, y_pred, zero_division=0)

fpr = fp / (fp + tn) if (fp + tn) else 0
fnr = fn / (fn + tp) if (fn + tp) else 0

print("\n" + "=" * 70)
print("RESULT")
print("=" * 70)

print("\nConfusion Matrix:")
print(cm)

print("\n                  Predicted")
print("                 BENIGN    DoS")
print(f"Actual BENIGN    {tn:7,}  {fp:7,}")
print(f"Actual DoS       {fn:7,}  {tp:7,}")

print("\nMetrics:")
print(f"  Accuracy           : {accuracy:.6f}")
print(f"  Precision          : {precision:.6f}")
print(f"  Recall             : {recall:.6f}")
print(f"  F1 Score           : {f1:.6f}")
print(f"  False Positive Rate: {fpr:.6f}")
print(f"  False Negative Rate: {fnr:.6f}")

print("\nInterpretation:")
print(f"  Correct BENIGN predictions : {tn:,}")
print(f"  False DoS alarms           : {fp:,}")
print(f"  Missed DoS attacks         : {fn:,}")
print(f"  Correct DoS detections     : {tp:,}")

print("\n" + "=" * 70)