"""Central configuration. All detection thresholds live here so they are easy to tune."""
from dataclasses import dataclass, asdict

SEVERITIES = ["Low", "Medium", "High", "Critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Config:
    # --- Rule 1: brute force (many failures, one IP -> one account) ---
    bf_threshold: int = 10
    bf_window_min: int = 5

    # --- Rule 2: credential stuffing (one IP tries many different accounts) ---
    cs_unique_users: int = 6
    cs_window_min: int = 10

    # --- Rule 3: low-and-slow brute force (same pair, long window) ---
    slow_threshold: int = 12
    slow_window_min: int = 360

    # --- Rule 4: distributed brute force (many IPs -> one account) ---
    dist_unique_ips: int = 8
    dist_window_min: int = 10

    # --- Rule 5: successful login after many failures ---
    breach_min_failures: int = 10
    breach_lookback_min: int = 15
    breach_followon_min: int = 30

    # --- Rule 6: off-hours privileged login ---
    off_hours_start: int = 0          # inclusive, 24h clock
    off_hours_end: int = 5            # exclusive
    privileged_users: tuple = ("admin", "root", "svc_backup", "dbadmin")
    known_ip_min_events: int = 5      # events outside off-hours that make an IP "known"
    off_hours_merge_gap_min: int = 120
    session_followon_min: int = 60

    # --- Rule 7: endpoint probing (bursts of 404s from one IP) ---
    probe_threshold: int = 15
    probe_window_min: int = 5

    # --- Rule 8: abnormally large downloads ---
    exfil_min_bytes: int = 20_000_000
    exfil_robust_z: float = 5.0
    exfil_min_history: int = 10
    exfil_merge_gap_min: int = 30

    # --- Rule 9: impossible travel ---
    travel_window_min: int = 60

    # --- Incident grouping ---
    incident_gap_min: int = 60

    def to_dict(self):
        return asdict(self)
