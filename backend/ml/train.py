"""Train the Nyx anomaly detector.

Generates synthetic training data using the demo traffic generators, fits an
IsolationForest, and serializes the model plus the scaler and feature metadata
to ``model.pkl``. The detector is unsupervised: it is trained predominantly on
benign traffic so that attack-like flows fall outside the learned distribution.

Run:
    cd backend && python -m ml.train
"""

from __future__ import annotations

import os
import sys
from typing import List

import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# Allow running both as a module (python -m ml.train) and as a script.
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from monitor import FEATURE_NAMES, features_to_vector  # noqa: E402
from demo import benign_flow, generate_event, ATTACK_PATTERNS  # noqa: E402


MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.pkl")

# Training composition.
N_BENIGN = 4000
N_ATTACK = 400  # small attack contamination across all patterns
RANDOM_STATE = 42


def build_dataset(seed: int = RANDOM_STATE) -> np.ndarray:
    """Build a synthetic feature matrix of mostly benign traffic."""
    import random

    random.seed(seed)
    np.random.seed(seed)

    rows: List[List[float]] = []

    for _ in range(N_BENIGN):
        rows.append(features_to_vector(benign_flow()))

    attacks = list(ATTACK_PATTERNS.keys())
    per_attack = max(N_ATTACK // len(attacks), 1)
    for attack in attacks:
        for _ in range(per_attack):
            rows.append(features_to_vector(generate_event(attack)))

    return np.asarray(rows, dtype=float)


def train() -> dict:
    """Train the model and persist it. Returns the saved bundle."""
    X = build_dataset()

    contamination = N_ATTACK / (N_BENIGN + N_ATTACK)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        max_samples="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(X_scaled)

    # Calibrate normalization bounds from raw decision_function scores so the
    # detector can map scores to a stable 0-100 risk range at inference time.
    raw_scores = model.decision_function(X_scaled)
    score_min = float(np.min(raw_scores))
    score_max = float(np.max(raw_scores))

    bundle = {
        "model": model,
        "scaler": scaler,
        "feature_names": FEATURE_NAMES,
        "score_min": score_min,
        "score_max": score_max,
        "contamination": contamination,
    }

    joblib.dump(bundle, MODEL_PATH)
    return bundle


if __name__ == "__main__":
    saved = train()
    print(f"Trained IsolationForest on {N_BENIGN + N_ATTACK} samples.")
    print(f"Features: {saved['feature_names']}")
    print(f"Score range: [{saved['score_min']:.4f}, {saved['score_max']:.4f}]")
    print(f"Saved model -> {MODEL_PATH}")
