"""Runs the trained autoencoder and turns unusual days into alerts.

Training happens in train_autoencoder.py with PyTorch. Here the saved weights are applied with plain
NumPy (three matrix multiplications), so the deployed server does not need PyTorch and fits a
512 MB free instance. tests/test_autoencoder.py checks both give the same numbers.
"""
from __future__ import annotations

import os
from functools import lru_cache

import numpy as np
import pandas as pd

from rules.detection import Alert
from neural_network.features import FEATURES, NAMES, build_features, evidence_events, to_matrix

MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "model", "autoencoder.npz")


class Autoencoder:
    def __init__(self, path=MODEL_PATH):
        z = np.load(path)
        self.mean, self.std, self.threshold = z["mean"], z["std"], float(z["threshold"])
        self.layers = [(z[f"W{i}"], z[f"b{i}"]) for i in range(int(z["n_layers"]))]
        if [str(n) for n in z["features"]] != NAMES:
            raise ValueError("The saved model was trained on different features; run train_autoencoder.py again.")

    def reconstruct(self, Z):
        h = Z
        for k, (W, b) in enumerate(self.layers):
            h = h @ W.T + b
            if k < len(self.layers) - 1:
                h = np.maximum(h, 0)          # ReLU on every layer except the last
        return h

    def errors(self, X: pd.DataFrame) -> np.ndarray:
        """Squared reconstruction error per feature."""
        Z = (to_matrix(X) - self.mean) / self.std
        return (self.reconstruct(Z) - Z) ** 2

    def score(self, X: pd.DataFrame) -> np.ndarray:
        """Mean error divided by the threshold: above 1.0 means 'unusual'."""
        return self.errors(X).mean(axis=1) / self.threshold


@lru_cache(maxsize=1)
def load_model() -> Autoencoder:
    return Autoencoder()


def _fmt(name, v):
    if name == "fail_ratio":
        return f"{FEATURES[name]} {v * 100:.0f}%"
    return f"{FEATURES[name]} {v:.1f}" if name.endswith("_mb") else f"{FEATURES[name]} {int(v)}"


def anomaly_alerts(df: pd.DataFrame, model: Autoencoder | None = None, sensitivity: float = 1.0) -> list:
    """One alert per (IP, day) whose score is above `sensitivity` (1.0 = the validated threshold)."""
    if df.empty:
        return []
    model = model or load_model()
    X = build_features(df)
    err = model.errors(X)
    score = err.mean(axis=1) / model.threshold
    alerts = []
    for i in np.flatnonzero(score > sensitivity):
        ip, day = X.index[i]
        row = X.iloc[i]
        top = [NAMES[j] for j in np.argsort(-err[i])[:3]]
        ev = evidence_events(df, ip, day, top)
        users = sorted(set(ev["username"]))
        alerts.append(Alert(
            "ml_anomaly", "Medium", ev["timestamp"].min(), ev["timestamp"].max(), [ip], users,
            [int(x) for x in ev["event_id"]],
            f"The neural network found the behaviour of {ip} on {day:%Y-%m-%d} unusual (anomaly score "
            f"{score[i]:.1f}, alert level {sensitivity:.1f}). Most unusual: {'; '.join(_fmt(f, row[f]) for f in top)}.",
            {"anomaly_score": round(float(score[i]), 1), "top_features": top,
             "observed": {f: round(float(row[f]), 2) for f in top}},
            link_users=set()))
    return alerts
