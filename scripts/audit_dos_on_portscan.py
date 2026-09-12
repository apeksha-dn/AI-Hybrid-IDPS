import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import joblib
from sklearn.metrics import confusion_matrix

from training.common import load_and_map_csv, clean_dataframe
from feature_engineering.feature_extractor import get_feature_order


DATASET = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
)

MODEL_DIR = PROJECT_ROOT / "models" / "dos"


print("=" * 70)
print("CROSS-ATTACK AUDIT: DoS MODEL ON REAL PortScan DATA")
print("=" * 70)

print("\nLoading real PortScan dataset...")
df = load_and_map_csv(DATASET)
print(f"Rows loaded: {len(df):,}")

df = clean_dataframe(df)
print(f"Rows after cleaning: {len(df):,}")

labels = df["label"].astype(str).str.strip()

is_portscan = labels.str.lower().eq("portscan")
is_benign = labels.str.lower().eq("benign")

df = df.loc[is_portscan | is_benign].copy()

labels = df["label"].astype(str).str.strip()

print("\nActual traffic:")
print(f"  BENIGN   : {(labels.str.lower() == 'benign').sum():,}")
print(f"  PortScan : {(labels.str.lower() == 'portscan').sum():,}")

feature_cols = get_feature_order()

print("\nLoading saved DoS model...")
model = joblib.load(MODEL_DIR / "model.joblib")
scaler = joblib.load(MODEL_DIR / "preprocessing.joblib")

X = scaler.transform(df[feature_cols].values)

print("Running DoS predictions...")
y_pred = model.predict(X)

actual_portscan = labels.str.lower().eq("portscan").values
predicted_dos = y_pred == 1

# PortScan rows incorrectly flagged as DoS
portscan_flagged = int((actual_portscan & predicted_dos).sum())
total_portscan = int(actual_portscan.sum())

# Benign rows incorrectly flagged as DoS
benign_mask = labels.str.lower().eq("benign").values
benign_flagged = int((benign_mask & predicted_dos).sum())
total_benign = int(benign_mask.sum())

print("\n" + "=" * 70)
print("RESULT")
print("=" * 70)

print("\nDoS predictions:")
print(f"  BENIGN predicted : {(y_pred == 0).sum():,}")
print(f"  DoS predicted    : {(y_pred == 1).sum():,}")

print("\nCross-attack behavior:")
print(
    f"  Real PortScan incorrectly flagged as DoS: "
    f"{portscan_flagged:,} / {total_portscan:,} "
    f"({100 * portscan_flagged / total_portscan:.4f}%)"
)

print(
    f"  Real BENIGN incorrectly flagged as DoS: "
    f"{benign_flagged:,} / {total_benign:,} "
    f"({100 * benign_flagged / total_benign:.4f}%)"
)

print("\nInterpretation:")
if total_portscan:
    rate = 100 * portscan_flagged / total_portscan
    if rate < 1:
        print("  Excellent: very little cross-detection of PortScan as DoS.")
    elif rate < 5:
        print("  Acceptable but some cross-detection exists.")
    else:
        print("  Significant cross-detection: investigate detector specificity.")

print("\n" + "=" * 70)