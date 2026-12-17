"""Harder test data that the rules were NOT designed for.

Used only for testing. Two groups, both with random timing, size and source address:
  * evasive attacks   - the same attack goals, deliberately paced to stay below the rule thresholds
  * benign look-alikes - legitimate but unusual days, to measure false alarms honestly

The autoencoder never sees any of these during training or threshold selection.
"""
from __future__ import annotations

import random
from datetime import timedelta

import pandas as pd

from data_generation import generate_logs as G

UA = "Mozilla/5.0 (Windows NT 10.0) Chrome/120"


def _ip(rng):
    return f"{G.ATTACK_NET}.{rng.randint(150, 250)}"


def _start(rng, lo=8, hi=11):
    return G.START + timedelta(days=rng.randint(0, 5), hours=rng.randint(lo, hi), minutes=rng.randint(0, 59))


def _fail(t, ip, user, atk):
    return G._ev(t, ip, user, "login", "FAILED", "/login", 401, 0, UA, "RU", atk)


def quiet_takeover(rng, users):
    """6-9 failures (rule 5 needs 10), then success, then many downloads just under 20 MB (rule 8's floor)."""
    atk, ip, t, u = ("EVA-01", "quiet_takeover"), _ip(rng), _start(rng), rng.choice(["amit", "meera", "rohit"])
    rows = []
    for _ in range(rng.randint(6, 9)):
        rows.append(_fail(t, ip, u, atk)); t += timedelta(seconds=rng.randint(15, 40))
    rows.append(G._ev(t, ip, u, "login", "SUCCESS", "/login", 200, 0, UA, "RU", atk))
    for i in range(rng.randint(8, 20)):
        t += timedelta(seconds=rng.randint(40, 120))
        rows.append(G._ev(t, ip, u, "download", "OK", f"/download/part_{i}.zip", 200, rng.randint(12_000_000, 19_500_000), UA, "RU", atk))
    return rows


def slow_stuffing(rng, users):
    """One account every 2.5-5 min, so never 6 accounts inside 10 minutes (rule 2)."""
    atk, ip, t, rows = ("EVA-02", "slow_credential_stuffing"), _ip(rng), _start(rng), []
    for i in range(rng.randint(12, 30)):
        rows.append(_fail(t, ip, f"acct{i}", atk)); t += timedelta(seconds=rng.randint(150, 300))
    return rows


def slow_scan(rng, users):
    """One 404 every 25-60 s, so never 15 inside 5 minutes (rule 7)."""
    atk, ip, t, rows = ("EVA-03", "slow_endpoint_scan"), _ip(rng), _start(rng), []
    for i in range(rng.randint(25, 100)):
        rows.append(G._ev(t, ip, "-", "request", "NOT_FOUND", f"/hidden/{i}", 404, 0, UA, "UA", atk))
        t += timedelta(seconds=rng.randint(25, 60))
    return rows


def very_slow_brute_force(rng, users):
    """One guess every 33-50 min, so never 12 inside 6 hours (rule 3). Runs for about a day."""
    atk, ip, t, rows = ("EVA-04", "very_slow_brute_force"), _ip(rng), _start(rng, 0, 2), []
    u = rng.choice(["dbadmin", "admin", "karan"])
    for _ in range(rng.randint(18, 26)):
        rows.append(_fail(t, ip, u, atk)); t += timedelta(minutes=rng.randint(33, 50))
    return rows


def insider_trickle(rng, users):
    """A real employee, from their usual IP, copying many medium files (each below the 20 MB floor)."""
    u = rng.choice(["vikram", "anita", "pooja"]); info = users[u]
    atk, t, rows = ("EVA-05", "insider_trickle_download"), _start(rng, 14, 17), []
    for i in range(rng.randint(12, 25)):
        rows.append(G._ev(t, info["ip"], u, "download", "OK", f"/download/design_{i}.zip", 200, rng.randint(8_000_000, 19_000_000), info["ua"], "IN", atk))
        t += timedelta(minutes=rng.randint(2, 8))
    return rows


EVASIVE = [quiet_takeover, slow_stuffing, slow_scan, very_slow_brute_force, insider_trickle]


# ------------------------------------------------------------------ benign but unusual
def forgotten_password(rng, users):
    u = rng.choice(["sneha", "arjun"]); info, t, rows = users[u], _start(rng), []
    for _ in range(rng.randint(4, 7)):
        rows.append(G._ev(t, info["ip"], u, "login", "FAILED", "/login", 401, 0, info["ua"], "IN")); t += timedelta(seconds=rng.randint(10, 40))
    G._normal_session(rows, rng, u, info, t, fail_prob=0)
    return rows


def big_legit_download(rng, users):
    u = "karan"; info, t, rows = users[u], _start(rng), []
    for i in range(rng.randint(1, 2)):
        rows.append(G._ev(t, info["ip"], u, "download", "OK", f"/download/release_{i}.iso", 200, rng.randint(15_000_000, 60_000_000), info["ua"], "IN"))
        t += timedelta(minutes=5)
    return rows


def broken_links(rng, users):
    u = "meera"; info, t, rows = users[u], _start(rng), []
    for _ in range(rng.randint(5, 12)):
        rows.append(G._ev(t, info["ip"], u, "request", "NOT_FOUND", rng.choice(G.MISSING), 404, 0, info["ua"], "IN")); t += timedelta(seconds=rng.randint(20, 90))
    return rows


def busy_day(rng, users):
    u = "ravi"; info, rows = users[u], []
    day = G.START + timedelta(days=rng.randint(0, 4))
    for h in (8, 10, 12, 14, 16, 18):
        G._normal_session(rows, rng, u, info, day + timedelta(hours=h), fail_prob=0)
    return rows


HARD_BENIGN = [forgotten_password, big_legit_download, broken_links, busy_day]


def generate_hard(seed=42, standard_attacks=False, evasive=True, hard_benign=True):
    """Normal week (optionally with the nine standard attacks) plus the harder cases. Returns (logs, truth, notes)."""
    raw, truth = G.generate(seed)
    raw = raw.merge(truth, on="event_id", how="left")
    if not standard_attacks:
        raw = raw[raw["attack_id"].isna()]
    raw = raw.drop(columns="event_id").assign(note=None)
    rng = random.Random(seed * 7919 + 1)
    ua_rng = random.Random(seed)      # rebuild the same users generate() used
    users = {n: {"ip": f"{G.NORMAL_NET}.{10 + i}", "ua": ua_rng.choice(G.USER_AGENTS)} for i, n in enumerate(G.USER_NAMES)}
    extra = []
    for make in (EVASIVE if evasive else []):
        extra += make(rng, users)
    for make in (HARD_BENIGN if hard_benign else []):
        extra += [r | {"note": make.__name__} for r in make(rng, users)]
    df = pd.concat([raw, pd.DataFrame(extra)] if extra else [raw], ignore_index=True)
    df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)
    df.insert(0, "event_id", range(1, len(df) + 1))
    truth = df.loc[df["attack_id"].notna(), ["event_id", "attack_id", "attack_type"]].reset_index(drop=True)
    notes = df.loc[df["note"].notna(), ["event_id", "note"]].reset_index(drop=True)
    return df[G.COLUMNS], truth, notes
