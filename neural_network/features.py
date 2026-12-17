"""Turns raw log events into numbers the neural network can read.

One row = one source IP on one calendar day. Ten behaviour counts, no IP address or username,
so the network learns *behaviour*, not identities.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

FEATURES = {
    "events": "total events",
    "failed_logins": "failed logins",
    "successful_logins": "successful logins",
    "fail_ratio": "share of logins that failed",
    "accounts_tried": "different accounts used",
    "not_found": "404 responses",
    "distinct_paths": "different pages requested",
    "downloads": "files downloaded",
    "download_mb": "total MB downloaded",
    "max_download_mb": "largest single download (MB)",
}
NAMES = list(FEATURES)


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    """Indexed by (source_ip, day). Expects the frame returned by detection.load_logs."""
    d = df.assign(day=df["timestamp"].dt.floor("D"))
    d["dl"] = d["event_type"] == "download"
    d["dl_mb"] = d["bytes_sent"].where(d["dl"], 0) / 1e6
    g = d.groupby(["source_ip", "day"])
    X = pd.DataFrame({
        "events": g.size(),
        "failed_logins": g["is_failed_login"].sum(),
        "successful_logins": g["is_success_login"].sum(),
        "accounts_tried": g["username"].nunique(),
        "not_found": g["is_not_found"].sum(),
        "distinct_paths": g["endpoint"].nunique(),
        "downloads": g["dl"].sum(),
        "download_mb": g["dl_mb"].sum(),
        "max_download_mb": g["dl_mb"].max(),
    })
    X["fail_ratio"] = X["failed_logins"] / (X["failed_logins"] + X["successful_logins"]).clip(lower=1)
    return X[NAMES].astype(float)


def to_matrix(X: pd.DataFrame) -> np.ndarray:
    """log(1+x): 40 vs 400 should matter about as much as 4 vs 40."""
    return np.log1p(X[NAMES].to_numpy(dtype=float))


def evidence_events(df: pd.DataFrame, ip: str, day, top_features) -> pd.DataFrame:
    """The log lines behind the features that looked strange."""
    g = df[(df["source_ip"] == ip) & (df["timestamp"].dt.floor("D") == day)]
    mask = pd.Series(False, index=g.index)
    for f in top_features:
        if f in ("failed_logins", "fail_ratio"):
            mask |= g["is_failed_login"]
        elif f == "successful_logins":
            mask |= g["is_success_login"]
        elif f == "accounts_tried":
            mask |= g["event_type"] == "login"
        elif f == "not_found":
            mask |= g["is_not_found"]
        elif f in ("downloads", "download_mb", "max_download_mb"):
            mask |= g["event_type"] == "download"
    return g[mask] if mask.any() else g
