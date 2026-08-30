"""
Train the DoS (single-source Denial of Service) detector.

Usage:
    python training/train_dos.py

Targets the CIC-IDS-2017 DoS attack labels: DoS Hulk, DoS GoldenEye,
DoS slowloris, DoS Slowhttptest, and Heartbleed (grouped with DoS in the
original dataset's Wednesday-workingHours.pcap_ISCX.csv).
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from training.train_common_runner import run_training
from training.common import PROJECT_ROOT

ATTACK_KEYWORDS = ["dos hulk", "dos goldeneye", "dos slowloris", "dos slowhttptest", "heartbleed"]
MODEL_DIR = PROJECT_ROOT / "models" / "dos"

if __name__ == "__main__":
    run_training("dos", ATTACK_KEYWORDS, MODEL_DIR)
