"""Detection engine: loads logs, runs nine defensive rules, returns structured alerts.

The engine is strictly read-only: it analyses log records and never contacts any host.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from rules.config import Config

REQUIRED_COLUMNS = ["timestamp", "source_ip", "username", "event_type", "status"]
OPTIONAL_DEFAULTS = {"endpoint": "", "http_status": 0, "bytes_sent": 0, "country": "UNK", "user_agent": ""}

RULE_LABELS = {
    "brute_force": "Brute-force login attempts",
    "credential_stuffing": "Credential stuffing",
    "slow_brute_force": "Low-and-slow brute force",
    "distributed_brute_force": "Distributed brute force",
    "breach_after_failures": "Successful login after repeated failures",
    "off_hours_privileged_login": "Off-hours privileged login",
    "endpoint_probing": "Endpoint probing",
    "large_data_transfer": "Abnormally large downloads",
    "impossible_travel": "Impossible travel",
    "ml_anomaly": "Unusual behaviour (neural network)",
}

# Indicative mapping only - verify against attack.mitre.org before quoting in a report.
MITRE = {
    "brute_force": "T1110.001 Password Guessing",
    "credential_stuffing": "T1110.004 Credential Stuffing",
    "slow_brute_force": "T1110.001 Password Guessing",
    "distributed_brute_force": "T1110 Brute Force",
    "breach_after_failures": "T1078 Valid Accounts",
    "off_hours_privileged_login": "T1078 Valid Accounts",
    "endpoint_probing": "T1595.003 Wordlist Scanning",
    "large_data_transfer": "TA0010 Exfiltration (tactic)",
    "impossible_travel": "T1078 Valid Accounts",
    "ml_anomaly": "No mapping (anomaly only)",
}


# ----------------------------------------------------------------------------- data model
@dataclass
class Alert:
    rule: str
    severity: str
    start: pd.Timestamp
    end: pd.Timestamp
    ips: list
    users: list
    event_ids: list
    description: str
    details: dict = field(default_factory=dict)
    alert_id: str = ""
    link_ips: set | None = None      # entities that may join this alert to others in an incident
    link_users: set | None = None

    def __post_init__(self):
        if self.link_ips is None:
            self.link_ips = set(self.ips)
        if self.link_users is None:
            self.link_users = set(self.users)

    @property
    def title(self):
        return RULE_LABELS[self.rule]

    @property
    def mitre(self):
        return MITRE[self.rule]

    def to_dict(self):
        return {
            "alert_id": self.alert_id, "rule": self.rule, "title": self.title, "severity": self.severity,
            "start": self.start.strftime("%Y-%m-%d %H:%M:%S"), "end": self.end.strftime("%Y-%m-%d %H:%M:%S"),
            "ips": list(self.ips), "users": list(self.users), "event_count": len(self.event_ids),
            "description": self.description, "details": self.details, "mitre": self.mitre,
        }


@dataclass
class Episode:
    key: tuple
    start: pd.Timestamp
    end: pd.Timestamp
    max_count: int
    frame: pd.DataFrame

    @property
    def event_ids(self):
        return [int(x) for x in self.frame["event_id"]]


# ----------------------------------------------------------------------------- loading
def _parse_timestamps(col) -> pd.Series:
    """Accepts plain or time-zoned timestamps.

    One zone throughout: the local clock time is kept, because the off-hours rule needs it.
    Several zones mixed: everything is converted to UTC.
    """
    text = col.astype(str).str.strip()
    zones = text.str.extract(r"(?<=\d)(Z|[+-]\d{2}:?\d{2})$")[0]
    has_time = text.str.contains(":", regex=False)
    if (zones.notna() & has_time).all() and zones.nunique() == 1:
        text = text.str.replace(r"(Z|[+-]\d{2}:?\d{2})$", "", regex=True)
    ts = pd.to_datetime(text, errors="coerce", utc=True, format="mixed")
    bad = int(ts.isna().sum())
    if bad:
        first = int(ts.isna().to_numpy().argmax()) + 2   # +1 header, +1 because rows start at 1
        raise ValueError(f"{bad} row(s) have a missing or unreadable timestamp (first at line {first} of the file).")
    return ts.dt.tz_localize(None)


def _clean(col, bad_chars, max_len) -> pd.Series:
    return col.astype(str).str.strip().str.replace(bad_chars, "_", regex=True).str.slice(0, max_len)


def load_logs(source) -> pd.DataFrame:
    """Load a CSV path or DataFrame and add the helper columns the rules rely on."""
    df = source.copy() if isinstance(source, pd.DataFrame) else pd.read_csv(source)
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Log file is missing required column(s): {', '.join(missing)}")
    for col, default in OPTIONAL_DEFAULTS.items():
        if col not in df.columns:
            df[col] = default
    df["timestamp"] = _parse_timestamps(df["timestamp"])
    if "event_id" in df.columns:
        ids = pd.to_numeric(df["event_id"], errors="coerce")
        if ids.isna().any() or ids.duplicated().any():
            raise ValueError("event_id must contain a unique number on every row (or leave the column out).")
        df["event_id"] = ids.astype("int64")
    # Attackers control these fields, so unusual characters are replaced before anyone (or any LLM) reads them.
    df["username"] = _clean(df["username"].fillna("-"), r"[^\w.@+$\\-]", 40)
    df["source_ip"] = _clean(df["source_ip"].fillna("unknown"), r"[^\w.:-]", 45)
    df["endpoint"] = _clean(df["endpoint"].fillna(""), r"[^\w./?=&%:@+~#-]", 80)
    df["country"] = _clean(df["country"].fillna("UNK"), r"[^\w -]", 20)
    df["status"] = df["status"].astype(str).str.upper()
    df["event_type"] = df["event_type"].astype(str).str.lower()
    df["http_status"] = pd.to_numeric(df["http_status"], errors="coerce").fillna(0).astype(int)
    df["bytes_sent"] = pd.to_numeric(df["bytes_sent"], errors="coerce").fillna(0).astype("int64")
    if "event_id" not in df.columns:
        df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)
        df["event_id"] = np.arange(1, len(df) + 1)
    df = df.sort_values(["timestamp", "event_id"], kind="stable").reset_index(drop=True)
    df["is_failed_login"] = (df["event_type"] == "login") & (df["status"] == "FAILED")
    df["is_success_login"] = (df["event_type"] == "login") & (df["status"] == "SUCCESS")
    df["is_not_found"] = (df["http_status"] == 404) | (df["status"] == "NOT_FOUND")
    return df


# ----------------------------------------------------------------------------- helpers
def burst_episodes(frame, group_cols, window_min, threshold, value_col=None):
    """Sliding-window burst detector.

    For every group, slides a time window over the events and fires when the number of
    *distinct* `value_col` values (or of events, if value_col is None) inside the window
    reaches `threshold`. Overlapping triggers are merged into one episode.
    """
    out = []
    if frame.empty:
        return out
    window = np.timedelta64(int(window_min * 60), "s")
    for key, g in frame.groupby(group_cols, sort=False):
        key = key if isinstance(key, tuple) else (key,)
        if len(g) < threshold:
            continue
        g = g.sort_values(["timestamp", "event_id"], kind="stable")
        ts = g["timestamp"].to_numpy()
        vals = (g[value_col] if value_col else g["event_id"]).to_numpy()
        counter, i, cur = Counter(), 0, None
        for j in range(len(g)):
            counter[vals[j]] += 1
            while ts[j] - ts[i] > window:
                counter[vals[i]] -= 1
                if counter[vals[i]] == 0:
                    del counter[vals[i]]
                i += 1
            n = len(counter)
            if n >= threshold:
                if cur is not None and i <= cur[1]:
                    cur[1], cur[2] = j, max(cur[2], n)
                else:
                    if cur is not None:
                        out.append(_episode(key, g, cur))
                    cur = [i, j, n]
        if cur is not None:
            out.append(_episode(key, g, cur))
    return out


def _episode(key, g, cur):
    sub = g.iloc[cur[0]: cur[1] + 1]
    return Episode(key=key, start=sub["timestamp"].iloc[0], end=sub["timestamp"].iloc[-1], max_count=cur[2], frame=sub)


def _span(start, end):
    s = start.strftime("%Y-%m-%d %H:%M:%S")
    e = end.strftime("%H:%M:%S") if start.date() == end.date() else end.strftime("%Y-%m-%d %H:%M:%S")
    return f"{s} and {e}"


def _followon(df, ip, user, start, minutes):
    m = (df["source_ip"] == ip) & (df["username"] == user) & (df["timestamp"] > start) \
        & (df["timestamp"] <= start + pd.Timedelta(minutes=minutes))
    return df.loc[m]


def _fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000


def _merge_by_gap(frame, gap_min):
    """Split a time-sorted frame into runs separated by more than gap_min minutes."""
    if frame.empty:
        return []
    frame = frame.sort_values(["timestamp", "event_id"], kind="stable")
    gaps = frame["timestamp"].diff() > pd.Timedelta(minutes=gap_min)
    return [g for _, g in frame.groupby(gaps.cumsum(), sort=False)]


# ----------------------------------------------------------------------------- rules
def rule_brute_force(df, cfg):
    alerts = []
    for ep in burst_episodes(df[df["is_failed_login"]], ["source_ip", "username"], cfg.bf_window_min, cfg.bf_threshold):
        ip, user = ep.key
        n = len(ep.event_ids)
        alerts.append(Alert(
            "brute_force", "Medium", ep.start, ep.end, [ip], [user], ep.event_ids,
            f"{ip} made {n} failed logins against '{user}' between {_span(ep.start, ep.end)} "
            f"(peak {ep.max_count} within {cfg.bf_window_min} min).",
            {"failed_attempts": n, "peak_in_window": ep.max_count, "window_min": cfg.bf_window_min}))
    return alerts


def rule_credential_stuffing(df, cfg):
    alerts = []
    eps = burst_episodes(df[df["is_failed_login"]], ["source_ip"], cfg.cs_window_min, cfg.cs_unique_users, "username")
    for ep in eps:
        ip = ep.key[0]
        users = sorted(ep.frame["username"].unique())
        alerts.append(Alert(
            "credential_stuffing", "High", ep.start, ep.end, [ip], users, ep.event_ids,
            f"{ip} tried {len(users)} different accounts ({len(ep.event_ids)} failed logins) between "
            f"{_span(ep.start, ep.end)}; no single account was hit hard, which is typical of credential stuffing.",
            {"unique_accounts": len(users), "failed_attempts": len(ep.event_ids), "window_min": cfg.cs_window_min},
            link_users=set()))  # the many tried accounts must not glue unrelated incidents together
    return alerts


def rule_slow_brute_force(df, cfg, covered_ids=frozenset()):
    alerts = []
    eps = burst_episodes(df[df["is_failed_login"]], ["source_ip", "username"], cfg.slow_window_min, cfg.slow_threshold)
    for ep in eps:
        if set(ep.event_ids) <= covered_ids:
            continue  # already explained by a faster brute-force alert
        ip, user = ep.key
        hours = (ep.end - ep.start).total_seconds() / 3600
        alerts.append(Alert(
            "slow_brute_force", "Medium", ep.start, ep.end, [ip], [user], ep.event_ids,
            f"{ip} spread {len(ep.event_ids)} failed logins against '{user}' over {hours:.1f} hours "
            f"({_span(ep.start, ep.end)}), slow enough to stay under per-minute thresholds.",
            {"failed_attempts": len(ep.event_ids), "duration_hours": round(hours, 1)}))
    return alerts


def rule_distributed_brute_force(df, cfg):
    alerts = []
    eps = burst_episodes(df[df["is_failed_login"]], ["username"], cfg.dist_window_min, cfg.dist_unique_ips, "source_ip")
    for ep in eps:
        user = ep.key[0]
        ips = sorted(ep.frame["source_ip"].unique())
        alerts.append(Alert(
            "distributed_brute_force", "High", ep.start, ep.end, ips, [user], ep.event_ids,
            f"Account '{user}' received {len(ep.event_ids)} failed logins from {len(ips)} different IPs between "
            f"{_span(ep.start, ep.end)}, consistent with a distributed (botnet-style) password attack.",
            {"unique_ips": len(ips), "failed_attempts": len(ep.event_ids), "window_min": cfg.dist_window_min},
            link_ips=set()))
    return alerts


def rule_breach_after_failures(df, cfg):
    alerts = []
    logins = df[df["event_type"] == "login"]
    lookback = np.timedelta64(int(cfg.breach_lookback_min * 60), "s")
    for (ip, user), g in logins.groupby(["source_ip", "username"], sort=False):
        if not g["is_success_login"].any():
            continue
        ts, ids = g["timestamp"].to_numpy(), g["event_id"].to_numpy()
        failed, success = g["is_failed_login"].to_numpy(), g["is_success_login"].to_numpy()
        for j in np.flatnonzero(success):
            in_window = failed & (ts < ts[j]) & (ts >= ts[j] - lookback)
            n_fail = int(in_window.sum())
            if n_fail < cfg.breach_min_failures:
                continue
            t_ok = g["timestamp"].iloc[j]
            follow = _followon(df, ip, user, t_ok, cfg.breach_followon_min)
            n_dl = int((follow["event_type"] == "download").sum())
            gb = int(follow.loc[follow["event_type"] == "download", "bytes_sent"].sum())
            evidence = [int(x) for x in ids[in_window]] + [int(ids[j])] + [int(x) for x in follow["event_id"]]
            first_fail = g["timestamp"][in_window].iloc[0]
            end = follow["timestamp"].max() if not follow.empty else t_ok
            desc = (f"'{user}' logged in successfully from {ip} at {t_ok:%Y-%m-%d %H:%M:%S} after {n_fail} failed "
                    f"attempts in the previous {cfg.breach_lookback_min} min; the same IP then made {len(follow)} "
                    f"follow-on requests within {cfg.breach_followon_min} min ({n_dl} downloads, {_fmt_bytes(gb)}).")
            alerts.append(Alert("breach_after_failures", "Critical", first_fail, end, [ip], [user], evidence, desc,
                                {"failed_before_success": n_fail, "follow_on_events": int(len(follow)),
                                 "follow_on_downloads": n_dl, "follow_on_bytes": gb}))
    return alerts


def rule_off_hours_privileged(df, cfg):
    alerts = []
    hour = df["timestamp"].dt.hour
    off = (hour >= cfg.off_hours_start) & (hour < cfg.off_hours_end)
    ok = df[df["is_success_login"] & off & df["username"].isin(cfg.privileged_users)]
    if ok.empty:
        return alerts
    day = df[~off]
    known_counts = day.groupby(["username", "source_ip"]).size()
    for (user, ip), g in ok.groupby(["username", "source_ip"], sort=False):
        known = int(known_counts.get((user, ip), 0)) >= cfg.known_ip_min_events
        for run in _merge_by_gap(g, cfg.off_hours_merge_gap_min):
            follow_ids, end = [], run["timestamp"].max()
            for t in run["timestamp"]:
                f = _followon(df, ip, user, t, cfg.session_followon_min)
                follow_ids += [int(x) for x in f["event_id"]]
                if not f.empty:
                    end = max(end, f["timestamp"].max())
            ids = sorted(set([int(x) for x in run["event_id"]] + follow_ids))
            t0 = run["timestamp"].iloc[0]
            country = run["country"].iloc[0]
            alerts.append(Alert(
                "off_hours_privileged_login", "Low" if known else "High", t0, end, [ip], [user], ids,
                f"Privileged account '{user}' logged in at {t0:%Y-%m-%d %H:%M} ({country}) during off-hours from "
                f"{'a source IP normally used by this account' if known else 'a source IP never seen for this account in business hours'}.",
                {"known_ip": known, "login_count": int(len(run)), "session_events": len(ids)}))
    return alerts


def rule_endpoint_probing(df, cfg):
    alerts = []
    for ep in burst_episodes(df[df["is_not_found"]], ["source_ip"], cfg.probe_window_min, cfg.probe_threshold):
        ip = ep.key[0]
        paths = ep.frame["endpoint"].value_counts()
        users = sorted(ep.frame["username"].unique())
        alerts.append(Alert(
            "endpoint_probing", "Medium", ep.start, ep.end, [ip], users, ep.event_ids,
            f"{ip} generated {len(ep.event_ids)} '404 Not Found' responses across {paths.size} distinct paths between "
            f"{_span(ep.start, ep.end)} (e.g. {', '.join(paths.index[:4])}), a pattern typical of automated scanning.",
            {"not_found_count": len(ep.event_ids), "distinct_paths": int(paths.size),
             "sample_paths": [str(p) for p in paths.index[:5]]}))
    return alerts


def rule_large_transfer(df, cfg):
    alerts = []
    dl = df[(df["event_type"] == "download") & (df["bytes_sent"] > 0)].copy()
    if dl.empty:
        return alerts
    dl["logb"] = np.log(dl["bytes_sent"].clip(lower=1))
    # Baseline = ordinary-sized downloads only. If the candidates themselves were part of the baseline,
    # a burst of huge files would inflate the spread and hide itself (masking).
    base = dl[dl["bytes_sent"] < cfg.exfil_min_bytes]
    if base.empty:
        base = dl
    g_med = base["logb"].median()
    g_mad = (base["logb"] - g_med).abs().median()
    stats = base.groupby("username")["logb"].agg(["median", "size"])
    stats["mad"] = (base["logb"] - base["username"].map(stats["median"])).abs().groupby(base["username"]).median()
    stats = stats[stats["size"] >= cfg.exfil_min_history]
    med = dl["username"].map(stats["median"]).fillna(g_med)
    mad = dl["username"].map(stats["mad"]).fillna(g_mad).clip(lower=0.25)
    dl["z"] = (dl["logb"] - med) / (1.4826 * mad)
    flagged = dl[(dl["bytes_sent"] >= cfg.exfil_min_bytes) & (dl["z"] >= cfg.exfil_robust_z)]
    for user, g in flagged.groupby("username", sort=False):
        for run in _merge_by_gap(g, cfg.exfil_merge_gap_min):
            total = int(run["bytes_sent"].sum())
            ips = sorted(run["source_ip"].unique())
            typical = _fmt_bytes(float(np.exp(med.loc[run.index[0]])))
            alerts.append(Alert(
                "large_data_transfer", "High", run["timestamp"].iloc[0], run["timestamp"].iloc[-1], ips, [user],
                [int(x) for x in run["event_id"]],
                f"'{user}' downloaded {len(run)} unusually large file(s) totalling {_fmt_bytes(total)} between "
                f"{_span(run['timestamp'].iloc[0], run['timestamp'].iloc[-1])}; the largest is "
                f"{_fmt_bytes(run['bytes_sent'].max())} versus a typical download of about {typical} for this account.",
                {"files": int(len(run)), "total_bytes": total, "max_robust_z": round(float(run['z'].max()), 1)}))
    return alerts


def rule_impossible_travel(df, cfg):
    alerts = []
    logins = df[df["is_success_login"] & (df["country"] != "UNK")]
    if logins.empty:
        return alerts
    home = logins.groupby("username")["country"].agg(lambda s: s.mode().iloc[0])
    window = pd.Timedelta(minutes=cfg.travel_window_min)
    for user, g in logins.groupby("username", sort=False):
        rows = g.sort_values(["timestamp", "event_id"], kind="stable")
        for k in range(1, len(rows)):
            prev, cur = rows.iloc[k - 1], rows.iloc[k]
            gap = cur["timestamp"] - prev["timestamp"]
            if cur["country"] != prev["country"] and cur["country"] != home[user] and gap <= window:
                mins = gap.total_seconds() / 60
                alerts.append(Alert(
                    "impossible_travel", "High", cur["timestamp"], cur["timestamp"], [cur["source_ip"]], [user],
                    [int(cur["event_id"])],
                    f"'{user}' logged in from {prev['country']} ({prev['source_ip']}) and {mins:.0f} min later from "
                    f"{cur['country']} ({cur['source_ip']}), which is not physically plausible without a VPN or shared credentials.",
                    {"from_country": prev["country"], "to_country": cur["country"], "minutes_apart": round(mins, 1)}))
    return alerts


# ----------------------------------------------------------------------------- orchestration
def run_all_rules(df: pd.DataFrame, cfg: Config | None = None) -> list:
    cfg = cfg or Config()
    bf = rule_brute_force(df, cfg)
    covered = {e for a in bf for e in a.event_ids}
    alerts = (bf + rule_credential_stuffing(df, cfg) + rule_slow_brute_force(df, cfg, covered)
              + rule_distributed_brute_force(df, cfg) + rule_breach_after_failures(df, cfg)
              + rule_off_hours_privileged(df, cfg) + rule_endpoint_probing(df, cfg)
              + rule_large_transfer(df, cfg) + rule_impossible_travel(df, cfg))
    alerts.sort(key=lambda a: (a.start, a.rule))
    for i, a in enumerate(alerts, 1):
        a.alert_id = f"ALR-{i:04d}"
    return alerts
