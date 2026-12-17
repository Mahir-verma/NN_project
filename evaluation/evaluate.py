"""Evaluate detections against the generator's ground-truth labels.

Event level   : did we flag the log lines that belong to planted attacks?
Scenario level: was each planted attack noticed at all (any of its events flagged)?
Alert level   : what share of raised alerts touch a real attack (alert precision)?
Incident level: how many incidents were produced, and how many are real?

The data is synthetic and written by the same person who wrote the rules, so high recall is
expected. The interesting numbers are the false positives caused by benign look-alikes.
"""
from __future__ import annotations

import pandas as pd

from rules.config import SEVERITY_RANK


def _safe_div(a, b):
    return round(a / b, 4) if b else None


def evaluate(df: pd.DataFrame, alerts: list, incidents: list, truth: pd.DataFrame, min_severity: str = "Low") -> dict:
    floor = SEVERITY_RANK[min_severity]
    sel = [a for a in alerts if SEVERITY_RANK[a.severity] >= floor]
    inc_sel = [i for i in incidents if SEVERITY_RANK[i["severity"]] >= floor]

    attack = set(int(x) for x in truth["event_id"])
    all_ids = set(int(x) for x in df["event_id"])
    flagged = {e for a in sel for e in a.event_ids}

    tp, fp = len(flagged & attack), len(flagged - attack)
    fn, tn = len(attack - flagged), len(all_ids - attack - flagged)

    scenarios = []
    for atk_id, g in truth.groupby("attack_id", sort=True):
        ids = set(int(x) for x in g["event_id"])
        hit = flagged & ids
        rules = sorted({a.rule for a in sel if set(a.event_ids) & ids})
        scenarios.append({"attack_id": atk_id, "attack_type": g["attack_type"].iloc[0], "events": len(ids),
                          "events_flagged": len(hit), "detected": bool(hit), "detected_by": ", ".join(rules) or "-"})
    detected = sum(s["detected"] for s in scenarios)

    alerts_real = sum(1 for a in sel if set(a.event_ids) & attack)
    inc_real = sum(1 for i in inc_sel if set(i["event_ids"]) & attack)

    return {
        "min_severity": min_severity,
        "event_level": {"true_positives": tp, "false_positives": fp, "false_negatives": fn, "true_negatives": tn,
                        "precision": _safe_div(tp, tp + fp), "recall": _safe_div(tp, tp + fn),
                        "false_positive_rate": _safe_div(fp, fp + tn)},
        "scenario_level": {"planted": len(scenarios), "detected": detected, "recall": _safe_div(detected, len(scenarios))},
        "alert_level": {"alerts": len(sel), "touching_real_attack": alerts_real, "precision": _safe_div(alerts_real, len(sel))},
        "incident_level": {"incidents": len(inc_sel), "real": inc_real, "false_alarm_incidents": len(inc_sel) - inc_real,
                           "precision": _safe_div(inc_real, len(inc_sel))},
        "scenarios": scenarios,
        "false_alarm_alerts": [{"alert_id": a.alert_id, "rule": a.rule, "severity": a.severity, "description": a.description}
                               for a in sel if not (set(a.event_ids) & attack)],
    }
