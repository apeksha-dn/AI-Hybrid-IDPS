"""
Train the DDoS (distributed Denial of Service) detector.

Usage:
    python training/train_ddos.py

Targets the CIC-IDS-2017 DDoS label (Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv).
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from training.train_common_runner import run_training
from training.common import PROJECT_ROOT

ATTACK_KEYWORDS = ["ddos"]
MODEL_DIR = PROJECT_ROOT / "models" / "ddos"

if __name__ == "__main__":
    run_training("ddos", ATTACK_KEYWORDS, MODEL_DIR)
