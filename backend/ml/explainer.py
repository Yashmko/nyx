"""SHAP-style explainability for Nyx detections.

Given a Detection, computes per-feature contributions to the anomaly score
using SHAP's TreeExplainer over the IsolationForest, and returns the top
contributing features. Falls back to a deterministic perturbation-based
attribution if SHAP is unavailable so the pipeline never breaks during a demo.

Contribution sign convention: a positive contribution means the feature pushed
the flow toward *more anomalous* (higher risk).
"""

from __future__ import annotations

import os
import sys
from typing import List, Optional, Tuple

import numpy as np
import joblib

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from monitor import FEATURE_NAMES, features_to_vector  # noqa: E402
from ml.detector import Detection, MODEL_PATH  # noqa: E402

try:
    import shap  # type: ignore
    SHAP_AVAILABLE = True
except Exception:  # pragma: no cover - shap optional
    SHAP_AVAILABLE = False

TOP_K = 3
Contribution = Tuple[str, float]


class Explainer:
    """Wraps a SHAP TreeExplainer over the trained IsolationForest bundle."""

    def __init__(self, model_path: str = MODEL_PATH):
        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Model not found at {model_path}. Run `python -m ml.train` first."
            )
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.scaler = bundle["scaler"]
        self.feature_names: List[str] = bundle["feature_names"]
        self._tree_explainer = None
        if SHAP_AVAILABLE:
            try:
                self._tree_explainer = shap.TreeExplainer(self.model)
            except Exception:
                self._tree_explainer = None

    def _scaled_vector(self, detection: Detection) -> np.ndarray:
        vector = np.asarray([features_to_vector(detection.features)], dtype=float)
        return self.scaler.transform(vector)

    def _shap_contributions(self, scaled: np.ndarray) -> Optional[np.ndarray]:
        if self._tree_explainer is None:
            return None
        try:
            values = self._tree_explainer.shap_values(scaled, check_additivity=False)
        except Exception:
            try:
                values = self._tree_explainer.shap_values(scaled)
            except Exception:
                return None
        arr = np.asarray(values)
        if arr.ndim == 2:
            arr = arr[0]
        elif arr.ndim == 3:
            arr = arr[0][0]
        # SHAP values explain decision_function output where higher = less
        # anomalous, so invert so positive = pushes toward anomalous.
        return -np.asarray(arr, dtype=float).reshape(-1)

    def _perturbation_contributions(self, scaled: np.ndarray) -> np.ndarray:
        """Fallback: measure each feature's effect by zeroing it (mean baseline).

        Working in scaled space, the mean is 0, so setting a feature to 0
        represents the baseline. The drop in decision_function attributable to
        the feature is its contribution toward anomaly.
        """
        base_score = float(self.model.decision_function(scaled)[0])
        contributions = np.zeros(len(self.feature_names), dtype=float)
        for i in range(len(self.feature_names)):
            perturbed = scaled.copy()
            perturbed[0, i] = 0.0
            score = float(self.model.decision_function(perturbed)[0])
            # base_score - score > 0 means the real value lowered the score
            # (more anomalous), i.e. pushed toward anomaly.
            contributions[i] = base_score - score
        return contributions

    def explain(self, detection: Detection, top_k: int = TOP_K) -> List[Contribution]:
        """Return the top_k (feature_name, contribution) tuples.

        Sorted by descending absolute contribution. Positive values pushed the
        flow toward more anomalous; negative values toward more normal.
        """
        scaled = self._scaled_vector(detection)

        contributions = self._shap_contributions(scaled)
        if contributions is None:
            contributions = self._perturbation_contributions(scaled)

        paired = list(zip(self.feature_names, contributions.tolist()))
        paired.sort(key=lambda kv: abs(kv[1]), reverse=True)
        top = paired[:top_k]
        return [(name, round(float(value), 4)) for name, value in top]


_default_explainer: Optional[Explainer] = None


def get_explainer() -> Explainer:
    """Lazily load and cache a module-level explainer instance."""
    global _default_explainer
    if _default_explainer is None:
        _default_explainer = Explainer()
    return _default_explainer


def explain(detection: Detection, top_k: int = TOP_K) -> List[Contribution]:
    """Convenience wrapper using the cached explainer."""
    return get_explainer().explain(detection, top_k=top_k)


if __name__ == "__main__":
    from demo import generate_event
    from ml.detector import Detector

    det = Detector()
    exp = Explainer()
    print("SHAP available:", SHAP_AVAILABLE)
    for atk in (None, "port_scan", "brute_force", "dos", "c2_beacon"):
        detection = det.score(generate_event(atk))
        label = atk or "benign"
        print(f"{label}: risk={detection.risk} -> {exp.explain(detection)}")
