"""
Train the Brute Force detector.

Usage:
    python training/train_bruteforce.py

Targets the CIC-IDS-2017 FTP-Patator and SSH-Patator labels
(Tuesday-WorkingHours.pcap_ISCX.csv).

NOTE: deliberately does NOT match the generic phrase "brute force" - the
dataset also contains a "Web Attack - Brute Force" label (a web-application
login brute force, in Thursday's WebAttacks file), which is a materially
different attack surface than the network-level FTP/SSH credential brute
force this detector targets. Matching on the generic phrase would silently
mix two different attack types into one detector's training data.
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from training.train_common_runner import run_training
from training.common import PROJECT_ROOT

ATTACK_KEYWORDS = ["ftp-patator", "ssh-patator"]
MODEL_DIR = PROJECT_ROOT / "models" / "bruteforce"

if __name__ == "__main__":
    run_training("bruteforce", ATTACK_KEYWORDS, MODEL_DIR)
