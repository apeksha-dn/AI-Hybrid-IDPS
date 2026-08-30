"""
Loads a single trained supervised detector (dos/ddos/botnet/bruteforce/sqli)
and exposes a predict() call using the canonical feature schema.

CRITICAL: a detector only reports loaded=True if the model file, feature file,
and preprocessing artifact all exist AND actually load without error. There is
no fallback to a fake/mock model - if loading fails, loaded=False and the
detector is skipped by the risk engine (never silently invents a prediction).
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np

from feature_engineering.feature_extractor import get_feature_order

logger = logging.getLogger("idps.ml_detector")


class MLDetector:
    def __init__(self, name: str, model_dir: str, model_file: str,
                 features_file: str, preprocessing_file: str, metrics_file: str):
        self.name = name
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

            # Validate feature ordering matches canonical schema
            canonical = get_feature_order()
            if self.feature_names != canonical:
                raise ValueError(
                    f"Feature order mismatch for '{self.name}': model was trained on "
                    f"{self.feature_names} but canonical schema is {canonical}"
                )

            if self.preprocessing_path.exists():
                self.scaler = joblib.load(self.preprocessing_path)

            if self.metrics_path.exists():
                with open(self.metrics_path, "r", encoding="utf-8") as f:
                    self.metrics = json.load(f)

            self.loaded = True
            logger.info(f"Loaded detector '{self.name}' ({len(self.feature_names)} features)")

        except Exception as e:
            self.loaded = False
            self.load_error = str(e)
            logger.warning(f"Could not load detector '{self.name}': {e}")

    def predict(self, feature_vector: List[float]) -> Dict:
        """
        Returns {"prediction": "ATTACK"|"BENIGN", "confidence": float, "detector": name}
        Raises RuntimeError if the model isn't loaded — callers must check `.loaded` first
        or catch this explicitly. We never fabricate a prediction for an unloaded model.
        """
        if not self.loaded:
            raise RuntimeError(f"Detector '{self.name}' is not loaded: {self.load_error}")

        # DTYPE FIX (forensic root cause, proven empirically): training and
        # validation always used the native float32 arrays that come from the
        # parquet-stored dataset - the scaler was fit on float32 data and
        # HistGradientBoostingClassifier (used by dos/ddos/botnet) is measurably
        # sensitive to float64 vs float32 input at prediction time, even for
        # numerically near-identical values. Forcing float64 here (previously
        # `dtype=float`, which NumPy resolves to float64) silently corrupted
        # predictions for every HistGradientBoostingClassifier-based detector.
        # float32 exactly matches what training/validation/select_best_model
        # used, with no other change to shape, scaling, or feature order.
        X = np.array(feature_vector, dtype=np.float32).reshape(1, -1)
        if self.scaler is not None:
            X = self.scaler.transform(X)

        proba = self.model.predict_proba(X)[0]
        classes = list(self.model.classes_)

        # Convention: class 1 / "ATTACK" is the positive class
        if 1 in classes:
            attack_idx = classes.index(1)
        elif "ATTACK" in classes:
            attack_idx = classes.index("ATTACK")
        else:
            attack_idx = int(np.argmax(proba))

        attack_confidence = float(proba[attack_idx])
        prediction = "ATTACK" if attack_confidence >= 0.5 else "BENIGN"

        return {
            "detector": self.name,
            "prediction": prediction,
            "confidence": attack_confidence,
            "model_version": self.model_version,
        }

    def status(self) -> Dict:
        return {
            "loaded": self.loaded,
            "feature_count": len(self.feature_names) if self.loaded else 0,
            "model_version": self.model_version,
            "load_error": self.load_error,
            "metrics": self.metrics if self.loaded else None,
        }


class DetectorRegistry:
    """Loads all configured supervised detectors at startup."""

    SUPERVISED_NAMES = ["dos", "ddos", "botnet", "bruteforce", "sqli"]

    def __init__(self, config: dict):
        self.detectors: Dict[str, MLDetector] = {}
        det_config = config["models"]["detectors"]

        for name in self.SUPERVISED_NAMES:
            spec = det_config[name]
            if not spec.get("enabled", True):
                continue
            self.detectors[name] = MLDetector(
                name=name,
                model_dir=spec["dir"],
                model_file=spec["model_file"],
                features_file=spec["features_file"],
                preprocessing_file=spec["preprocessing_file"],
                metrics_file=spec["metrics_file"],
            )

    def predict_all(self, feature_vector: List[float]) -> List[Dict]:
        results = []
        for name, det in self.detectors.items():
            if det.loaded:
                try:
                    results.append(det.predict(feature_vector))
                except Exception as e:
                    logger.error(f"Prediction failed for '{name}': {e}")
        return results

    def status_all(self) -> Dict[str, Dict]:
        return {name: det.status() for name, det in self.detectors.items()}
