import sys
from pathlib import Path

# ============================================================
# PROJECT ROOT
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd

from training.common import clean_dataframe
from detection.ml_detector import MLDetector


# ============================================================
# PATHS
# ============================================================

DATASET = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
)

MODEL_DIR = PROJECT_ROOT / "models" / "ddos"


# ============================================================
# HEADER
# ============================================================

print("=" * 70)
print("CROSS-ATTACK AUDIT: DDoS MODEL ON REAL PortScan DATA")
print("=" * 70)


# ============================================================
# LOAD DATASET
# ============================================================

print("\nLoading real PortScan dataset...")

df = pd.read_csv(DATASET)

print(f"Rows loaded: {len(df):,}")


# ============================================================
# CLEAN DATA
# ============================================================

before_cleaning = len(df)

df = clean_dataframe(df)

print(f"Rows after cleaning: {len(df):,}")


# ============================================================
# FIND LABEL COLUMN ROBUSTLY
# ============================================================
#
# CIC-IDS2017 uses " Label" with a leading space.
# We search using strip() so whitespace does not matter.
# ============================================================

label_column = next(
    (
        col
        for col in df.columns
        if str(col).strip().lower() == "label"
    ),
    None
)

if label_column is None:
    print("\nERROR: Could not find the dataset label column.")
    print("\nAvailable columns:")
    for col in df.columns:
        print(repr(col))

    raise RuntimeError("Label column not found in dataset.")


print(f"\nLabel column detected: {label_column!r}")


# ============================================================
# NORMALIZE LABELS
# ============================================================

labels = (
    df[label_column]
    .astype(str)
    .str.strip()
    .str.lower()
)


# ============================================================
# IDENTIFY TRAFFIC TYPES
# ============================================================

benign_mask = labels == "benign"
portscan_mask = labels == "portscan"


print("\nActual traffic:")
print(f"  BENIGN   : {benign_mask.sum():,}")
print(f"  PortScan : {portscan_mask.sum():,}")


# ============================================================
# LOAD SAVED DDOS MODEL
# ============================================================

print("\nLoading saved DDoS model...")

detector = MLDetector(
    name="ddos",
    model_file=MODEL_DIR / "model.joblib",
    features_file=MODEL_DIR / "feature_names.json",
    preprocessing_file=MODEL_DIR / "preprocessing.joblib",
    metrics_file=MODEL_DIR / "metrics.json",
)

# ============================================================
# PREPARE FEATURES
# ============================================================

print("Preparing features...")

X = df.drop(columns=[label_column])


# ============================================================
# RUN DDOS PREDICTIONS
# ============================================================

print("Running DDoS predictions...")

predictions = detector.predict(X)


# ============================================================
# HANDLE MODEL OUTPUT
# ============================================================

if isinstance(predictions, dict):

    if "prediction" in predictions:
        prediction_values = predictions["prediction"]

    elif "predictions" in predictions:
        prediction_values = predictions["predictions"]

    else:
        raise RuntimeError(
            "Could not find prediction values in MLDetector output."
        )

else:
    prediction_values = predictions


prediction_values = pd.Series(
    prediction_values,
    index=df.index
)


# ============================================================
# NORMALIZE PREDICTION VALUES
# ============================================================

prediction_strings = (
    prediction_values
    .astype(str)
    .str.strip()
    .str.lower()
)


# ============================================================
# IDENTIFY DDOS PREDICTIONS
# ============================================================

ddos_mask = prediction_strings.isin(
    [
        "attack",
        "ddos",
        "1",
        "true"
    ]
)


# ============================================================
# RESULTS
# ============================================================

print("\n" + "=" * 70)
print("RESULT")
print("=" * 70)


# ============================================================
# OVERALL PREDICTIONS
# ============================================================

benign_predicted = (~ddos_mask).sum()
ddos_predicted = ddos_mask.sum()

print("\nDDoS predictions:")
print(f"  BENIGN predicted : {benign_predicted:,}")
print(f"  DDoS predicted   : {ddos_predicted:,}")


# ============================================================
# CROSS-ATTACK ANALYSIS
# ============================================================

portscan_flagged_as_ddos = (
    portscan_mask & ddos_mask
).sum()

benign_flagged_as_ddos = (
    benign_mask & ddos_mask
).sum()


portscan_total = portscan_mask.sum()
benign_total = benign_mask.sum()


# ============================================================
# RATES
# ============================================================

if portscan_total > 0:
    portscan_cross_rate = (
        portscan_flagged_as_ddos
        / portscan_total
        * 100
    )
else:
    portscan_cross_rate = 0.0


if benign_total > 0:
    benign_false_positive_rate = (
        benign_flagged_as_ddos
        / benign_total
        * 100
    )
else:
    benign_false_positive_rate = 0.0


# ============================================================
# DISPLAY CROSS-ATTACK RESULTS
# ============================================================

print("\nCross-attack behavior:")

print(
    f"  Real PortScan incorrectly flagged as DDoS: "
    f"{portscan_flagged_as_ddos:,} / {portscan_total:,} "
    f"({portscan_cross_rate:.4f}%)"
)

print(
    f"  Real BENIGN incorrectly flagged as DDoS: "
    f"{benign_flagged_as_ddos:,} / {benign_total:,} "
    f"({benign_false_positive_rate:.4f}%)"
)


# ============================================================
# INTERPRETATION
# ============================================================

print("\nInterpretation:")

if portscan_cross_rate < 1:
    print(
        "  Excellent: very little cross-detection "
        "of PortScan as DDoS."
    )

elif portscan_cross_rate < 5:
    print(
        "  Acceptable: some cross-detection exists, "
        "but remains limited."
    )

else:
    print(
        "  Significant cross-detection: "
        "further investigation is recommended."
    )


# ============================================================
# END
# ============================================================

print("=" * 70)