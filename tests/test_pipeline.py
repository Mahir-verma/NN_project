"""Unit tests for the rules, incident grouping, and the end-to-end demo."""
import pandas as pd
import pytest

from rules.config import Config
from rules.detection import load_logs, run_all_rules
from evaluation.evaluate import evaluate
from data_generation.generate_logs import generate
from rules.incidents import build_incidents
from rules.pipeline import run_pipeline

T0 = pd.Timestamp("2026-11-02 10:00:00")


def mk(rows):
    df = pd.DataFrame(rows)
    df.insert(0, "event_id", range(1, len(df) + 1))
    return load_logs(df)


def login(offset_s, ip, user, status="FAILED", country="IN", base=T0):
    return {"timestamp": base + pd.Timedelta(seconds=offset_s), "source_ip": ip, "username": user,
            "event_type": "login", "status": status, "country": country}


def rules_of(alerts):
    return [a.rule for a in alerts]


# ------------------------------------------------------------------ brute force
def test_brute_force_fires_exactly_at_threshold():
    assert "brute_force" in rules_of(run_all_rules(mk([login(i * 10, "1.1.1.1", "carol") for i in range(10)])))
    assert "brute_force" not in rules_of(run_all_rules(mk([login(i * 10, "1.1.1.1", "carol") for i in range(9)])))


def test_brute_force_respects_time_window():
    # 10 failures but 60 s apart: no 5-minute window ever holds more than 6.
    assert "brute_force" not in rules_of(run_all_rules(mk([login(i * 60, "1.1.1.1", "carol") for i in range(10)])))


# ------------------------------------------------------------------ credential stuffing
def test_credential_stuffing_needs_distinct_accounts():
    many = [login(i * 10, "2.2.2.2", f"user{i}") for i in range(6)]
    same = [login(i * 10, "2.2.2.2", "user0") for i in range(6)]
    assert "credential_stuffing" in rules_of(run_all_rules(mk(many)))
    assert "credential_stuffing" not in rules_of(run_all_rules(mk(same)))


# ------------------------------------------------------------------ breach after failures
def test_breach_after_failures_is_critical_and_boundary_correct():
    base = [login(i * 10, "3.3.3.3", "carol") for i in range(10)]
    alerts = run_all_rules(mk(base + [login(120, "3.3.3.3", "carol", "SUCCESS")]))
    assert [a.severity for a in alerts if a.rule == "breach_after_failures"] == ["Critical"]
    alerts = run_all_rules(mk(base[:9] + [login(120, "3.3.3.3", "carol", "SUCCESS")]))
    assert "breach_after_failures" not in rules_of(alerts)


# ------------------------------------------------------------------ impossible travel
def test_impossible_travel_flags_away_login_but_not_return_home():
    rows = [login(d * 86400, "9.9.9.9", "dave", "SUCCESS", "IN") for d in range(5)]
    day = 6 * 86400
    rows += [login(day, "9.9.9.9", "dave", "SUCCESS", "IN"),
             login(day + 600, "8.8.8.8", "dave", "SUCCESS", "NG"),      # 10 min later, other country
             login(day + 900, "9.9.9.9", "dave", "SUCCESS", "IN")]      # back home: must not alert
    travel = [a for a in run_all_rules(mk(rows)) if a.rule == "impossible_travel"]
    assert len(travel) == 1 and travel[0].details["to_country"] == "NG"


# ------------------------------------------------------------------ large transfers (regression)
def test_large_transfer_burst_is_not_masked_by_its_own_baseline():
    rows = []
    # A realistically wide spread of ordinary downloads (100 KB .. 4 MB)...
    for i, size in enumerate([100_000, 200_000, 300_000, 400_000, 500_000, 700_000, 1_000_000, 1_500_000, 2_500_000, 4_000_000]):
        rows.append({"timestamp": T0 + pd.Timedelta(hours=i), "source_ip": "4.4.4.4", "username": "bob",
                     "event_type": "download", "status": "OK", "bytes_sent": size})
    # ...then 7 huge files. If these were allowed into the baseline they would inflate the spread
    # and hide themselves (z of only ~1.6 against the threshold of 5).
    for k in range(7):
        rows.append({"timestamp": T0 + pd.Timedelta(days=1, minutes=k * 3), "source_ip": "4.4.4.4", "username": "bob",
                     "event_type": "download", "status": "OK", "bytes_sent": 1_000_000_000})
    big = [a for a in run_all_rules(mk(rows)) if a.rule == "large_data_transfer"]
    assert len(big) == 1 and big[0].details["files"] == 7


# ------------------------------------------------------------------ incident grouping
def test_alerts_sharing_an_ip_merge_into_one_incident():
    rows = [login(i * 10, "3.3.3.3", "carol") for i in range(10)] + [login(120, "3.3.3.3", "carol", "SUCCESS")]
    df = mk(rows)
    _, incidents = run_pipeline(df)
    assert len(incidents) == 1
    assert {"breach_after_failures", "brute_force"} <= set(incidents[0]["rules"])
    assert incidents[0]["severity"] == "Critical"


def test_stuffing_does_not_glue_unrelated_incidents_through_tried_usernames():
    base = pd.Timestamp("2026-11-03 04:00:00")
    rows = [login(i * 10, "5.5.5.5", u, base=base) for i, u in enumerate(["admin", "a", "b", "c", "d", "e"])]
    rows.append(login(1200, "6.6.6.6", "admin", "SUCCESS", "BR", base=base))  # off-hours admin login 20 min later
    df = mk(rows)
    alerts = run_all_rules(df)
    assert {"credential_stuffing", "off_hours_privileged_login"} <= set(rules_of(alerts))
    assert len(build_incidents(alerts, df, Config())) == 2


# ------------------------------------------------------------------ end to end
@pytest.fixture(scope="module")
def demo():
    raw, truth = generate(42)
    df = load_logs(raw)
    alerts, incidents = run_pipeline(df)
    return df, alerts, incidents, truth


def test_generator_is_deterministic():
    a, _ = generate(7)
    b, _ = generate(7)
    assert a.equals(b)


def test_every_planted_scenario_is_detected(demo):
    df, alerts, incidents, truth = demo
    res = evaluate(df, alerts, incidents, truth, "Low")
    missed = [s["attack_id"] for s in res["scenarios"] if not s["detected"]]
    assert not missed, f"undetected scenarios: {missed}"


def test_medium_and_above_is_high_precision(demo):
    df, alerts, incidents, truth = demo
    res = evaluate(df, alerts, incidents, truth, "Medium")
    assert res["event_level"]["precision"] >= 0.95 and res["event_level"]["recall"] >= 0.95


def test_benign_lookalikes_do_produce_false_alarms(demo):
    # The demo is only honest if it contains benign behaviour that gets flagged.
    df, alerts, incidents, truth = demo
    assert evaluate(df, alerts, incidents, truth, "Low")["false_alarm_alerts"]
