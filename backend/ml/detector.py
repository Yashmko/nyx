"""Anomaly detector wrapper.

Loads the serialized IsolationForest bundle and scores flow-level feature dicts,
returning a normalized 0-100 risk score plus a flagged decision. Keeps the raw
IsolationForest score available for the explainability layer.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional

import numpy as np
import joblib

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from monitor import FEATURE_NAMES, features_to_vector  # noqa: E402

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.pkl")

# Flows scoring above this are flagged. Tunable for demo precision/recall.
DEFAULT_THRESHOLD = 65.0


@dataclass
class Detection:
    """Result of scoring a single flow."""

    risk: float                 # 0-100, higher = more anomalous
    flagged: bool
    raw_score: float            # IsolationForest decision_function (lower = anomalous)
    features: Dict[str, float]

    def to_dict(self) -> dict:
        return {
            "risk": self.risk,
            "flagged": self.flagged,
            "raw_score": self.raw_score,
            "features": self.features,
        }


class Detector:
    """Loads a trained bundle and scores flows."""

    def __init__(self, model_path: str = MODEL_PATH, threshold: float = DEFAULT_THRESHOLD):
        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Model not found at {model_path}. Run `python -m ml.train` first."
            )
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.scaler = bundle["scaler"]
        self.feature_names: List[str] = bundle["feature_names"]
        self.score_min: float = bundle["score_min"]
        self.score_max: float = bundle["score_max"]
        self.threshold = threshold

        if self.feature_names != FEATURE_NAMES:
            raise ValueError("Model feature names do not match monitor.FEATURE_NAMES.")

    def _normalize(self, raw_score: float) -> float:
        """Map a raw decision_function score to a 0-100 risk value.

        decision_function returns lower values for more anomalous points, so we
        invert: risk = 100 when score == score_min, risk = 0 when score == score_max.
        """
        span = self.score_max - self.score_min
        if span <= 0:
            return 0.0
        normalized = (self.score_max - raw_score) / span
        risk = float(np.clip(normalized, 0.0, 1.0) * 100.0)
        return round(risk, 2)

    def score(self, features: Dict[str, float]) -> Detection:
        """Score a single flow feature dict."""
        vector = np.asarray([features_to_vector(features)], dtype=float)
        scaled = self.scaler.transform(vector)
        raw_score = float(self.model.decision_function(scaled)[0])
        risk = self._normalize(raw_score)
        return Detection(
            risk=risk,
            flagged=risk > self.threshold,
            raw_score=raw_score,
            features=dict(features),
        )

    def score_vector(self, vector: List[float]) -> Detection:
        """Score an already-ordered feature vector."""
        features = {name: float(vector[i]) for i, name in enumerate(self.feature_names)}
        return self.score(features)


_default_detector: Optional[Detector] = None


def get_detector() -> Detector:
    """Lazily load and cache a module-level detector instance."""
    global _default_detector
    if _default_detector is None:
        _default_detector = Detector()
    return _default_detector


if __name__ == "__main__":
    from demo import generate_event

    det = Detector()
    print("benign:", det.score(generate_event(None)).to_dict())
    for atk in ("port_scan", "brute_force", "dos", "c2_beacon"):
        result = det.score(generate_event(atk))
        print(f"{atk}: risk={result.risk} flagged={result.flagged}")
