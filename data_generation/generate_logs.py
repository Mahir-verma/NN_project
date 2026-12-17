"""Synthetic log generator.

Produces one week of web-application/auth logs: realistic normal traffic plus nine planted
attack scenarios and a few benign look-alikes (night-shift admin, VPN user) that make the
detector earn its precision score. Everything uses reserved documentation IP ranges
(RFC 5737), so no real address is ever involved.

    python -m data_generation.generate_logs --seed 42 --out data
"""
import argparse
import math
import os
import random
from datetime import datetime, timedelta

import pandas as pd

START = datetime(2026, 11, 2)  # a Monday
DAYS = 7

NORMAL_NET = "198.51.100"      # RFC 5737 TEST-NET-2  -> internal/normal users
ATTACK_NET = "203.0.113"       # RFC 5737 TEST-NET-3  -> attackers
OTHER_NET = "192.0.2"          # RFC 5737 TEST-NET-1  -> VPN exits, botnet nodes

USER_NAMES = ["admin", "dbadmin", "ravi", "simran", "john", "priya", "amit", "neha",
              "karan", "meera", "vikram", "anita", "rohit", "sneha", "arjun", "pooja"]
USER_AGENTS = ["Mozilla/5.0 (Windows NT 10.0) Chrome/120", "Mozilla/5.0 (Macintosh) Safari/17",
               "Mozilla/5.0 (X11; Linux) Firefox/121", "Mozilla/5.0 (iPhone) Mobile Safari/17"]
PATHS = ["/dashboard", "/reports", "/profile", "/api/data", "/settings", "/search", "/files", "/inbox"]
MISSING = ["/old-report", "/favicon.old", "/missing-page", "/legacy/help"]
COLUMNS = ["event_id", "timestamp", "source_ip", "username", "event_type", "status",
           "endpoint", "http_status", "bytes_sent", "user_agent", "country"]


def _ev(t, ip, user, etype, status, endpoint, http, nbytes, ua, country, atk=None):
    return {"timestamp": t.replace(microsecond=0), "source_ip": ip, "username": user,
            "event_type": etype, "status": status, "endpoint": endpoint, "http_status": http,
            "bytes_sent": nbytes, "user_agent": ua, "country": country,
            "attack_id": atk[0] if atk else None, "attack_type": atk[1] if atk else None}


def _normal_session(rows, rng, user, info, t, fail_prob=0.06):
    ip, ua = info["ip"], info["ua"]
    for _ in range(rng.choice([1, 1, 2]) if rng.random() < fail_prob else 0):
        rows.append(_ev(t, ip, user, "login", "FAILED", "/login", 401, 0, ua, "IN"))
        t += timedelta(seconds=rng.randint(5, 25))
    rows.append(_ev(t, ip, user, "login", "SUCCESS", "/login", 200, 0, ua, "IN"))
    for _ in range(rng.randint(5, 25)):
        t += timedelta(seconds=rng.randint(20, 240))
        if rng.random() < 0.02:
            rows.append(_ev(t, ip, user, "request", "NOT_FOUND", rng.choice(MISSING), 404, 0, ua, "IN"))
        else:
            rows.append(_ev(t, ip, user, "request", "OK", rng.choice(PATHS), 200, rng.randint(2_000, 60_000), ua, "IN"))
    if rng.random() < 0.4:
        for _ in range(rng.randint(1, 3)):
            t += timedelta(seconds=rng.randint(30, 300))
            size = int(min(15_000_000, rng.lognormvariate(math.log(400_000), 0.9)))
            rows.append(_ev(t, ip, user, "download", "OK", f"/download/report_{rng.randint(100, 999)}.pdf", 200, size, ua, "IN"))


def _normal_traffic(rows, rng, users):
    for d in range(DAYS):
        day0 = START + timedelta(days=d)
        weekday = d < 5
        for user, info in users.items():
            for _ in range(rng.randint(2, 4) if weekday else rng.randint(0, 1)):
                hour = rng.triangular(7, 20, 11)
                _normal_session(rows, rng, user, info, day0 + timedelta(hours=hour))


def _benign_lookalikes(rows, rng, users):
    """Legitimate behaviour that rules will (rightly or wrongly) flag -> realistic false positives."""
    # On-call admins logging in at night from their usual IP.
    for user, day, hh, mm in [("admin", 0, 1, 10), ("admin", 2, 2, 20), ("dbadmin", 3, 0, 40)]:
        _normal_session(rows, rng, user, users[user], START + timedelta(days=day, hours=hh, minutes=mm), fail_prob=0)
    # simran logs in at home, then 20 minutes later through a VPN exit in another country.
    t = START + timedelta(days=0, hours=10)
    s = users["simran"]
    rows.append(_ev(t, s["ip"], "simran", "login", "SUCCESS", "/login", 200, 0, s["ua"], "IN"))
    rows.append(_ev(t + timedelta(minutes=20), f"{OTHER_NET}.200", "simran", "login", "SUCCESS", "/login", 200, 0, s["ua"], "NL"))


# --------------------------------------------------------------------------- attacks
def _atk_brute_force(rows, rng):
    atk, ip, t = ("ATK-01", "brute_force"), f"{ATTACK_NET}.45", START + timedelta(days=1, hours=14, minutes=5)
    for _ in range(40):
        rows.append(_ev(t, ip, "admin", "login", "FAILED", "/login", 401, 0, "curl/8.4.0", "RU", atk))
        t += timedelta(seconds=rng.randint(4, 7))


def _atk_credential_stuffing(rows, rng):
    atk, ip, t = ("ATK-02", "credential_stuffing"), f"{ATTACK_NET}.61", START + timedelta(days=2, hours=9, minutes=30)
    names = ["ravi", "simran", "john", "priya", "amit", "neha", "root", "svc_backup", "test", "guest", "oracle",
             "postgres", "ubuntu", "user1", "user2", "administrator", "support", "info", "sales", "backup",
             "ftp", "mysql", "dev", "demo", "operator", "manager", "hr", "finance"]
    for name in names:
        rows.append(_ev(t, ip, name, "login", "FAILED", "/login", 401, 0, "python-requests/2.31", "CN", atk))
        t += timedelta(seconds=rng.randint(8, 15))


def _atk_breach(rows, rng):
    atk, ip, t = ("ATK-03", "breach_after_failures"), f"{ATTACK_NET}.88", START + timedelta(days=3, hours=15, minutes=10)
    ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/120"
    for _ in range(16):
        rows.append(_ev(t, ip, "priya", "login", "FAILED", "/login", 401, 0, ua, "RU", atk))
        t += timedelta(seconds=rng.randint(10, 20))
    rows.append(_ev(t, ip, "priya", "login", "SUCCESS", "/login", 200, 0, ua, "RU", atk))
    for path in ["/settings", "/api/users", "/api/users/export", "/files", "/api/data", "/reports"]:
        t += timedelta(seconds=rng.randint(30, 90))
        rows.append(_ev(t, ip, "priya", "request", "OK", path, 200, rng.randint(5_000, 80_000), ua, "RU", atk))
    for name, size in [("customer_db.csv", 62_000_000), ("payroll_2026.xlsx", 95_000_000)]:
        t += timedelta(seconds=rng.randint(60, 120))
        rows.append(_ev(t, ip, "priya", "download", "OK", f"/download/{name}", 200, size, ua, "RU", atk))


def _atk_low_and_slow(rows, rng):
    atk, ip, t = ("ATK-04", "low_and_slow"), f"{ATTACK_NET}.99", START + timedelta(days=2, hours=8)
    end = t + timedelta(hours=8)
    while t < end:
        rows.append(_ev(t, ip, "dbadmin", "login", "FAILED", "/login", 401, 0, "Hydra/9.5", "BR", atk))
        t += timedelta(minutes=rng.randint(15, 25))


def _atk_off_hours_admin(rows, rng):
    atk, ip, t = ("ATK-05", "off_hours_admin_login"), f"{ATTACK_NET}.77", START + timedelta(days=4, hours=3, minutes=12)
    ua = "Mozilla/5.0 (X11; Linux) Firefox/121"
    rows.append(_ev(t, ip, "admin", "login", "SUCCESS", "/login", 200, 0, ua, "BR", atk))
    for path in ["/admin/users", "/admin/config", "/admin/audit"]:
        t += timedelta(seconds=rng.randint(40, 120))
        rows.append(_ev(t, ip, "admin", "request", "OK", path, 200, rng.randint(3_000, 30_000), ua, "BR", atk))


def _atk_probing(rows, rng):
    atk, ip, t = ("ATK-06", "endpoint_probing"), f"{ATTACK_NET}.120", START + timedelta(days=5, hours=11, minutes=50)
    paths = ["/admin", "/backup.zip", "/.env", "/wp-login.php", "/phpmyadmin", "/config.php", "/.git/config",
             "/server-status", "/db.sql", "/console", "/actuator/env", "/api/v1/debug"]
    for _ in range(60):
        rows.append(_ev(t, ip, "-", "request", "NOT_FOUND", rng.choice(paths), 404, 0, "Nikto/2.5", "UA", atk))
        t += timedelta(seconds=rng.randint(1, 4))


def _atk_exfil(rows, rng, users):
    atk, t, info = ("ATK-07", "data_exfiltration"), START + timedelta(days=5, hours=21, minutes=40), users["john"]
    for i in range(7):
        rows.append(_ev(t, info["ip"], "john", "download", "OK", f"/download/archive_{i}.zip", 200,
                        rng.randint(200_000_000, 450_000_000), info["ua"], "IN", atk))
        t += timedelta(minutes=rng.randint(3, 7))


def _atk_impossible_travel(rows, rng, users):
    atk, t, info = ("ATK-08", "impossible_travel"), START + timedelta(days=6, hours=10, minutes=15), users["neha"]
    rows.append(_ev(t, info["ip"], "neha", "login", "SUCCESS", "/login", 200, 0, info["ua"], "IN"))
    rows.append(_ev(t + timedelta(minutes=14), f"{ATTACK_NET}.140", "neha", "login", "SUCCESS", "/login", 200, 0,
                    "Mozilla/5.0 (Windows NT 10.0) Edge/120", "NG", atk))


def _atk_distributed(rows, rng):
    atk, t = ("ATK-09", "distributed_brute_force"), START + timedelta(days=4, hours=16, minutes=20)
    countries = ["VN", "ID", "TR", "EG", "PK", "BD", "UA", "RO", "MX", "AR", "TH", "PH", "ZA", "KZ"]
    events = []
    for k, country in enumerate(countries):
        ip = f"{OTHER_NET}.{50 + k}"
        for _ in range(3):
            events.append(_ev(t + timedelta(seconds=rng.randint(0, 480)), ip, "ravi", "login", "FAILED",
                              "/login", 401, 0, "Go-http-client/2.0", country, atk))
    rows.extend(events)


def generate(seed=42):
    """Return (logs_df, ground_truth_df)."""
    rng = random.Random(seed)
    users = {name: {"ip": f"{NORMAL_NET}.{10 + i}", "ua": rng.choice(USER_AGENTS)} for i, name in enumerate(USER_NAMES)}
    rows = []
    _normal_traffic(rows, rng, users)
    _benign_lookalikes(rows, rng, users)
    _atk_brute_force(rows, rng)
    _atk_credential_stuffing(rows, rng)
    _atk_breach(rows, rng)
    _atk_low_and_slow(rows, rng)
    _atk_off_hours_admin(rows, rng)
    _atk_probing(rows, rng)
    _atk_exfil(rows, rng, users)
    _atk_impossible_travel(rows, rng, users)
    _atk_distributed(rows, rng)

    df = pd.DataFrame(rows).sort_values("timestamp", kind="stable").reset_index(drop=True)
    df.insert(0, "event_id", range(1, len(df) + 1))
    truth = df.loc[df["attack_id"].notna(), ["event_id", "attack_id", "attack_type"]].reset_index(drop=True)
    return df[COLUMNS], truth


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="data")
    args = ap.parse_args()
    df, truth = generate(args.seed)
    os.makedirs(args.out, exist_ok=True)
    df.to_csv(os.path.join(args.out, "logs.csv"), index=False)
    truth.to_csv(os.path.join(args.out, "ground_truth.csv"), index=False)
    print(f"Wrote {len(df):,} events ({len(truth)} labelled attack events, "
          f"{truth['attack_id'].nunique()} scenarios) to {args.out}/")


if __name__ == "__main__":
    main()
