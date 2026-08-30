"""
Train the SQL Injection detector.

Usage:
    python training/train_sqli.py

Targets the CIC-IDS-2017 "SQL Injection" label (part of
Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv).

NOTE: CIC-IDS-2017 contains a relatively small number of SQL Injection flow
samples (dataset-wide, on the order of tens of rows). run_training() will
raise a clear error if there aren't enough positive samples to train
meaningfully rather than silently training on too little data - see
min_positive_samples in train_common_runner.py.
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from training.train_common_runner import run_training
from training.common import PROJECT_ROOT

ATTACK_KEYWORDS = ["sql injection"]
MODEL_DIR = PROJECT_ROOT / "models" / "sqli"

if __name__ == "__main__":
    # Lower min_positive_samples since SQL Injection is a rare class in CIC-IDS-2017.
    run_training("sqli", ATTACK_KEYWORDS, MODEL_DIR, min_positive_samples=10)
