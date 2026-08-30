"""
Discover CIC-IDS-2017 CSVs under data/raw/, clean them, normalize column
names to the canonical feature schema, and cache the result to
data/processed/cic_ids_2017_clean.parquet so every train_*.py script reads
the same cleaned data instead of re-parsing raw CSVs each time.

Usage:
    python training/prepare_dataset.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from training.common import PROJECT_ROOT, load_dataset, clean_dataframe

RAW_DIR = PROJECT_ROOT / "data" / "raw"
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
OUTPUT_PATH = PROCESSED_DIR / "cic_ids_2017_clean.parquet"


def main():
    print(f"Looking for CIC-IDS-2017 CSVs in: {RAW_DIR}")
    df = load_dataset(RAW_DIR)
    print(f"Loaded {len(df)} raw rows from {df['label'].notna().sum() if 'label' in df.columns else 'unknown'} labeled rows")

    df = clean_dataframe(df)

    if "label" not in df.columns:
        raise RuntimeError(
            "No 'label' column survived column mapping - check that the CSVs "
            "have the expected CICFlowMeter 'Label' column."
        )

    print("\nLabel distribution:")
    print(df["label"].value_counts().to_string())

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    df.to_parquet(OUTPUT_PATH, index=False)
    print(f"\nSaved cleaned dataset ({len(df)} rows) to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
