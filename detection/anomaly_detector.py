"""
Unsupervised anomaly detector (Isolation Forest by default).

Purpose: flag traffic that differs significantly from learned normal/benign
behavior. This is explicitly NOT a zero-day guarantee - see the documented
limitation below, which is also surfaced via the API and LIMITATIONS.md.

LIMITATION (do not remove or soften this in surfaced text):
"The anomaly detector can identify traffic that differs significantly from
learned normal behavior and may help flag previously unseen attacks. It
cannot guarantee detection of all zero-day attacks."
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np

from feature_engineering.feature_extractor import get_feature_order

logger = logging.getLogger("idps.anomaly_detector")

LIMITATION_TEXT = (
    "The anomaly detector can identify traffic that differs significantly from "
    "learned normal behavior and may help flag previously unseen attacks. It "
    "cannot guarantee detection of all zero-day attacks."
)


class AnomalyDetector:
    def __init__(self, model_dir: str, model_file: str, features_file: str,
                 preprocessing_file: str, metrics_file: str):
        self.model_dir = Path(model_dir)
        self.model_path = self.model_dir / model_file
        self.features_path = self.model_dir / features_file
        self.preprocessing_path = self.model_dir / preprocessing_file
        self.metrics_path = self.model_dir / metrics_file

        self.model = None
        self.scaler = None
        self.feature_names: List[str] = []
        self.metrics: dict = {}
        self.loaded = False
        self.load_error: Optional[str] = None
        self.model_version: Optional[str] = None

        self._load()

    def _load(self):
        try:
            if not self.model_path.exists():
                raise FileNotFoundError(f"Model file not found: {self.model_path}")
            if not self.features_path.exists():
                raise FileNotFoundError(f"Feature file not found: {self.features_path}")

            self.model = joblib.load(self.model_path)

            with open(self.features_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            self.feature_names = meta["feature_names"]
            self.model_version = meta.get("model_version", "unknown")

            canonical = get_feature_order()
            if self.feature_names != canonical:
                raise ValueError(
                    f"Feature order mismatch for anomaly detector: trained on "
                    f"{self.feature_names} but canonical schema is {canonical}"
                )

            if self.preprocessing_path.exists():
                self.scaler = joblib.load(self.preprocessing_path)

            if self.metrics_path.exists():
                with open(self.metrics_path, "r", encoding="utf-8") as f:
                    self.metrics = json.load(f)

            self.loaded = True
            logger.info(f"Loaded anomaly detector ({len(self.feature_names)} features)")

        except Exception as e:
            self.loaded = False
            self.load_error = str(e)
            logger.warning(f"Could not load anomaly detector: {e}")

    def score(self, feature_vector: List[float]) -> Dict:
        """
        Returns an anomaly score normalized to [0, 1] where higher = more anomalous,
        plus the raw IsolationForest decision_function value for transparency.
        """
        if not self.loaded:
            raise RuntimeError(f"Anomaly detector is not loaded: {self.load_error}")

        # Consistency fix matching ml_detector.py: use float32 to match the
        # dtype training/validation used. Empirically confirmed harmless for
        # IsolationForest specifically (decision_function values identical to
        # float32 vs float64 input in forensic testing) - applied here only
        # for consistency and to remove latent risk if the algorithm changes,
        # not because IsolationForest exhibited the bug.
        X = np.array(feature_vector, dtype=np.float32).reshape(1, -1)
        if self.scaler is not None:
            X = self.scaler.transform(X)

        raw_score = float(self.model.decision_function(X)[0])   # higher = more normal
        is_outlier = int(self.model.predict(X)[0]) == -1         # -1 = outlier, 1 = inlier

        # Normalize: IsolationForest decision_function is roughly in [-0.5, 0.5]
        # Invert and clip so higher normalized_score = more anomalous.
        normalized = max(0.0, min(1.0, 0.5 - raw_score))

        return {
            "detector": "anomaly",
            "is_anomaly": is_outlier,
            "anomaly_score": normalized,
            "raw_decision_function": raw_score,
            "model_version": self.model_version,
            "limitation": LIMITATION_TEXT,
        }

    def status(self) -> Dict:
        return {
            "loaded": self.loaded,
            "feature_count": len(self.feature_names) if self.loaded else 0,
            "model_version": self.model_version,
            "load_error": self.load_error,
            "metrics": self.metrics if self.loaded else None,
            "limitation": LIMITATION_TEXT,
        }
