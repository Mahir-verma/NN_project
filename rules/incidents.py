"""Group related alerts into incidents so an analyst sees one story instead of many alerts."""
from __future__ import annotations

import pandas as pd

from rules.config import Config, SEVERITY_RANK
from rules.detection import MITRE

# First match wins: most serious interpretation first.
CATEGORIES = [
    ({"breach_after_failures"}, "Account takeover after password attack"),
    ({"large_data_transfer", "impossible_travel"}, "Possible account compromise with bulk data download"),
    ({"large_data_transfer", "off_hours_privileged_login"}, "Possible account compromise with bulk data download"),
    ({"large_data_transfer"}, "Possible data exfiltration"),
    ({"credential_stuffing"}, "Credential stuffing attack"),
    ({"distributed_brute_force"}, "Distributed password-guessing attack"),
    ({"brute_force"}, "Password brute-force attempt"),
    ({"slow_brute_force"}, "Low-and-slow password attack"),
    ({"endpoint_probing"}, "Web reconnaissance (endpoint probing)"),
    ({"impossible_travel"}, "Suspicious login (impossible travel)"),
    ({"off_hours_privileged_login"}, "Off-hours privileged login"),
    ({"ml_anomaly"}, "Unusual behaviour found by the neural network"),
]


def _category(rules: set) -> str:
    for needed, label in CATEGORIES:
        if needed <= rules:
            return label
    return "Suspicious activity"


def build_incidents(alerts: list, df: pd.DataFrame, cfg: Config | None = None) -> list:
    cfg = cfg or Config()
    n = len(alerts)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    gap = pd.Timedelta(minutes=cfg.incident_gap_min)
    for i in range(n):
        for j in range(i + 1, n):
            a, b = alerts[i], alerts[j]
            share = (a.link_ips & b.link_ips) or (a.link_users & b.link_users)
            if share and max(a.start, b.start) - min(a.end, b.end) <= gap:
                parent[find(i)] = find(j)

    groups = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(alerts[i])

    incidents = []
    for members in groups.values():
        members.sort(key=lambda a: a.start)
        rules = {a.rule for a in members}
        ips = list(dict.fromkeys(ip for a in members for ip in a.ips))
        users = list(dict.fromkeys(u for a in members for u in a.users if u != "-"))
        ids = sorted({e for a in members for e in a.event_ids})
        ev = df[df["event_id"].isin(ids)]
        dl = ev[ev["event_type"] == "download"]
        severity = max((a.severity for a in members), key=SEVERITY_RANK.get)
        category = _category(rules)
        parts = []
        if len(ips) == 1:
            parts.append(ips[0])
        elif ips:
            parts.append(f"{len(ips)} IPs")
        if len(users) == 1:
            parts.append(f"account '{users[0]}'")
        elif users:
            parts.append(f"{len(users)} accounts")
        start, end = min(a.start for a in members), max(a.end for a in members)
        incidents.append({
            "severity": severity,
            "category": category,
            "title": f"{category} ({' / '.join(parts)})",
            "start": start.strftime("%Y-%m-%d %H:%M:%S"),
            "end": end.strftime("%Y-%m-%d %H:%M:%S"),
            "duration_min": round((end - start).total_seconds() / 60, 1),
            "ips": ips, "users": users,
            "countries": sorted(set(ev["country"]) - {"UNK"}),
            "rules": sorted(rules),
            "mitre": sorted({MITRE[r] for r in rules}),
            "event_ids": ids,
            "stats": {
                "events_in_evidence": len(ids),
                "failed_logins": int(ev["is_failed_login"].sum()),
                "successful_logins": int(ev["is_success_login"].sum()),
                "not_found_responses": int(ev["is_not_found"].sum()),
                "downloads": int(len(dl)),
                "bytes_downloaded": int(dl["bytes_sent"].sum()),
            },
            "alerts": [a.to_dict() for a in members],
        })

    incidents.sort(key=lambda x: (-SEVERITY_RANK[x["severity"]], x["start"]))
    for i, inc in enumerate(incidents, 1):
        inc["incident_id"] = f"INC-{i:03d}"
    return incidents
