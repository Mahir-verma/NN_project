"""One function that turns a log DataFrame into alerts and incidents (shared by CLI and API)."""
from __future__ import annotations

from neural_network.autoencoder import anomaly_alerts
from rules.config import Config
from rules.detection import run_all_rules
from rules.incidents import build_incidents

DETECTORS = ("rules", "autoencoder", "hybrid")


def _not_already_explained(ml_alerts, rule_alerts):
    """If one rule alert already contains all of the network's evidence, note the agreement on that alert
    instead of raising a second one (otherwise a 14-address attack would become 14 extra incidents)."""
    covered = [(set(a.event_ids), a) for a in rule_alerts]
    keep = []
    for m in ml_alerts:
        match = next((a for ids, a in covered if set(m.event_ids) <= ids), None)
        if match is None:
            keep.append(m)
        else:
            match.details["neural_network_agrees_score"] = max(m.details["anomaly_score"], match.details.get("neural_network_agrees_score", 0))
    return keep


def run_pipeline(df, cfg: Config | None = None, detector: str = "rules", sensitivity: float = 1.0):
    """detector: 'rules' (baseline), 'autoencoder' (neural network) or 'hybrid' (both)."""
    if detector not in DETECTORS:
        raise ValueError(f"detector must be one of {', '.join(DETECTORS)}")
    cfg = cfg or Config()
    alerts = run_all_rules(df, cfg) if detector != "autoencoder" else []
    if detector != "rules":
        alerts += _not_already_explained(anomaly_alerts(df, sensitivity=sensitivity), alerts)
        alerts.sort(key=lambda a: (a.start, a.rule))
        for i, a in enumerate(alerts, 1):
            a.alert_id = f"ALR-{i:04d}"
    return alerts, build_incidents(alerts, df, cfg)
