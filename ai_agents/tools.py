"""Read-only tools the Investigator agent may use.

Every tool only counts things in the uploaded logs. None of them opens a network connection, changes
data or runs a command. `run_tool` is the single gate: unknown tools and unknown IPs/accounts are refused.
"""
from __future__ import annotations

import pandas as pd

from neural_network.autoencoder import load_model
from neural_network.features import FEATURES, NAMES, build_features


def _t(x):
    return x.strftime("%Y-%m-%d %H:%M:%S")


def _mb(x):
    return round(float(x) / 1e6, 1)


def ip_activity(df, ip):
    """Everything one address did: accounts, countries, failed/successful logins, 404s, downloads."""
    g = df[df["source_ip"] == ip]
    dl = g[g["event_type"] == "download"]
    return {"ip": ip, "events": len(g), "first_seen": _t(g["timestamp"].min()), "last_seen": _t(g["timestamp"].max()),
            "active_days": int(g["timestamp"].dt.date.nunique()), "countries": sorted(set(g["country"]))[:5],
            "accounts": sorted(set(g["username"]))[:8], "account_count": int(g["username"].nunique()),
            "failed_logins": int(g["is_failed_login"].sum()), "successful_logins": int(g["is_success_login"].sum()),
            "not_found": int(g["is_not_found"].sum()), "downloads": len(dl), "downloaded_mb": _mb(dl["bytes_sent"].sum())}


def account_activity(df, username):
    """Which addresses and countries used one account, with login results for the busiest addresses."""
    g = df[df["username"] == username]
    per = g.groupby("source_ip").agg(events=("event_id", "size"), failed=("is_failed_login", "sum"), ok=("is_success_login", "sum"))
    per = per.sort_values("events", ascending=False)
    return {"username": username, "address_count": len(per), "countries": sorted(set(g["country"]))[:15],
            "failed_logins": int(g["is_failed_login"].sum()), "successful_logins": int(g["is_success_login"].sum()),
            "busiest_addresses": [{"ip": ip, "events": int(r.events), "failed_logins": int(r.failed), "successful_logins": int(r.ok)}
                                  for ip, r in per.head(4).iterrows()]}


def logins_after_failures(df, ip):
    """Did this address get in after failing? Counts failures in the 60 minutes before each success."""
    g = df[(df["source_ip"] == ip) & (df["event_type"] == "login")]
    hits = []
    for _, r in g[g["is_success_login"]].iterrows():
        before = g[(g["username"] == r["username"]) & g["is_failed_login"] & (g["timestamp"] < r["timestamp"])
                   & (g["timestamp"] >= r["timestamp"] - pd.Timedelta(minutes=60))]
        if len(before) >= 3:
            hits.append({"username": r["username"], "time": _t(r["timestamp"]), "failures_before": len(before)})
    return {"ip": ip, "got_in_after_failures": bool(hits), "cases": hits[:3]}


def download_summary(df, ip):
    """What this address downloaded, compared with a typical download in the whole log."""
    dl = df[df["event_type"] == "download"]
    g = dl[dl["source_ip"] == ip]
    return {"ip": ip, "downloads": len(g), "total_mb": _mb(g["bytes_sent"].sum()),
            "largest_mb": _mb(g["bytes_sent"].max()) if len(g) else 0.0,
            "typical_download_mb": _mb(dl["bytes_sent"].median()) if len(dl) else 0.0,
            "files": g.sort_values("bytes_sent", ascending=False)["endpoint"].head(4).tolist()}


def usual_address(df, username, ip):
    """Is this an address the account normally uses? Yes if it logged in from there on 3 or more days."""
    g = df[(df["username"] == username) & (df["source_ip"] == ip) & df["is_success_login"]]
    days = int(g["timestamp"].dt.date.nunique())
    return {"username": username, "ip": ip, "days_with_successful_login": days, "usual_address": days >= 3}


def anomaly_explanation(df, ip):
    """The neural network's score for this address on its most unusual day, and the reasons."""
    X = build_features(df[df["source_ip"] == ip])
    model = load_model()
    err, score = model.errors(X), model.score(X)
    i = int(score.argmax())
    top = sorted(range(len(NAMES)), key=lambda j: -err[i][j])[:3]
    return {"ip": ip, "day": X.index[i][1].strftime("%Y-%m-%d"), "anomaly_score": round(float(score[i]), 1), "alert_level": 1.0,
            "unusual": bool(score[i] > 1), "reasons": [{"feature": FEATURES[NAMES[j]], "value": round(float(X.iloc[i, j]), 2)} for j in top]}


TOOLS = {"ip_activity": (ip_activity, ["ip"]), "account_activity": (account_activity, ["username"]),
         "logins_after_failures": (logins_after_failures, ["ip"]), "download_summary": (download_summary, ["ip"]),
         "usual_address": (usual_address, ["username", "ip"]), "anomaly_explanation": (anomaly_explanation, ["ip"])}


class ToolRefused(ValueError):
    pass


def describe_tools() -> str:
    return "\n".join(f"- {n}({', '.join(a)}): {f.__doc__.strip().splitlines()[0]}" for n, (f, a) in TOOLS.items())


def run_tool(df, name, args) -> dict:
    if name not in TOOLS:
        raise ToolRefused(f"'{name}' is not an allowed tool")
    fn, needed = TOOLS[name]
    if not isinstance(args, dict) or set(args) != set(needed):
        raise ToolRefused(f"{name} needs exactly: {', '.join(needed)}")
    args = {k: str(v) for k, v in args.items()}
    if "ip" in args and not (df["source_ip"] == args["ip"]).any():
        raise ToolRefused(f"address '{args['ip'][:45]}' is not in the logs")
    if "username" in args and not (df["username"] == args["username"]).any():
        raise ToolRefused(f"account '{args['username'][:40]}' is not in the logs")
    return fn(df, **args)
