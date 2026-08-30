"""
Train the Botnet detector.

Usage:
    python training/train_botnet.py

Targets the CIC-IDS-2017 Bot label (Friday-WorkingHours-Morning.pcap_ISCX.csv).
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from training.train_common_runner import run_training
from training.common import PROJECT_ROOT

ATTACK_KEYWORDS = ["bot"]
MODEL_DIR = PROJECT_ROOT / "models" / "botnet"

if __name__ == "__main__":
    run_training("botnet", ATTACK_KEYWORDS, MODEL_DIR)
