"""Offline incident summaries, built only from facts computed by the detection engine.

The quick command-line report and the Report Writer agent's offline mode both use this file.
The LLM lives in llm.py and is only ever called by the agents in agents.py.
"""
from __future__ import annotations

REASONS = {
    "breach_after_failures": "a login succeeded after a burst of failures, so the credentials were probably guessed and the account should be treated as compromised",
    "large_data_transfer": "unusually large downloads suggest possible data theft",
    "credential_stuffing": "one source tried many accounts, which suggests leaked credential lists are being tested",
    "distributed_brute_force": "failures arrived from many IPs at once, which suggests a coordinated botnet-style attack",
    "brute_force": "repeated password failures against one account",
    "slow_brute_force": "failures were paced to evade per-minute thresholds",
    "endpoint_probing": "a burst of not-found requests indicates automated scanning for exposed paths",
    "impossible_travel": "the same account appeared in two countries too quickly for real travel",
    "off_hours_privileged_login": "privileged access outside business hours is higher risk",
    "ml_anomaly": "the behaviour does not match what the neural network learned from normal days; this shows it is unusual, not that it is an attack",
}


def _list(items, n=6):
    items = list(items)
    shown = ", ".join(str(i) for i in items[:n])
    return shown + (f" and {len(items) - n} more" if len(items) > n else "")


def recommendations(facts) -> list:
    rules = {a["rule"] for a in facts["alerts"]}
    ips, users = _list(facts["source_ips"], 4), _list(facts["accounts"], 4)
    rec = []
    if "breach_after_failures" in rules:
        rec += [f"Treat account(s) {users} as compromised: disable active sessions, force a password reset and require MFA.",
                f"Block {ips} at the firewall/WAF and review everything those accounts accessed after the login."]
    if "large_data_transfer" in rules:
        rec.append(f"Review the downloaded files and confirm with the owner of {users} whether the transfer was expected; "
                   "apply download volume limits or DLP alerts.")
    if rules & {"brute_force", "slow_brute_force", "credential_stuffing", "distributed_brute_force"}:
        rec += [f"Rate-limit or temporarily block the offending source(s): {ips}.",
                "Enable account lockout/throttling and MFA on the targeted accounts."]
    if "credential_stuffing" in rules:
        rec.append("Check whether any of the targeted accounts reuse passwords exposed in public breaches and force resets where needed.")
    if "endpoint_probing" in rules:
        rec += [f"Block or challenge {ips} at the WAF.", "Confirm that the probed paths (admin, backup, config files) are not publicly reachable."]
    if "impossible_travel" in rules:
        rec.append(f"Contact the owner of {users} to confirm whether a VPN was used; if not, revoke sessions and reset credentials.")
    if "off_hours_privileged_login" in rules:
        rec.append(f"Verify with the owner of {users} that the off-hours login was authorised; review the actions taken in that session.")
    rec.append("Preserve the relevant log lines as evidence and record the outcome in the incident ticket.")
    return list(dict.fromkeys(rec))


def build_facts(incident: dict) -> dict:
    """Compact, JSON-safe view of an incident - this is all the agents start from."""
    return {
        "incident_id": incident["incident_id"], "severity": incident["severity"], "category": incident["category"],
        "start": incident["start"], "end": incident["end"], "duration_minutes": incident["duration_min"],
        "source_ips": incident["ips"][:20], "source_ip_count": len(incident["ips"]),
        "accounts": incident["users"][:20], "account_count": len(incident["users"]),
        "countries": incident["countries"], "stats": incident["stats"], "mitre_techniques": incident["mitre"],
        "alerts": [{"rule": a["rule"], "severity": a["severity"], "start": a["start"], "end": a["end"],
                    "description": a["description"], "details": a["details"]} for a in incident["alerts"]],
    }


def template_summary(facts: dict) -> str:
    rules = [a["rule"] for a in facts["alerts"]]
    s = facts["stats"]
    lines = ["**What happened**"]
    lines += [f"- {a['start'][11:16]} - {a['description']}" for a in facts["alerts"]]
    lines += ["", "**Affected assets**",
              f"- Accounts: {_list(facts['accounts']) or 'none identified'}",
              f"- Source IPs: {_list(facts['source_ips'])}" + (f" (countries: {', '.join(facts['countries'])})" if facts["countries"] else ""),
              f"- Evidence: {s['events_in_evidence']} log events, {s['failed_logins']} failed logins, "
              f"{s['successful_logins']} successful logins, {s['downloads']} downloads",
              "", f"**Severity and why**", f"- {facts['severity']}: " + "; ".join(dict.fromkeys(REASONS[r] for r in rules)) + ".",
              "", "**Likely attack type**", f"- {facts['category']} ({'; '.join(facts['mitre_techniques'])})",
              "", "**Recommended defensive actions**"]
    lines += [f"- {r}" for r in recommendations(facts)]
    return "\n".join(lines)


def summarize_incident(incident: dict) -> dict:
    return {"text": template_summary(build_facts(incident)), "source": "template", "note": ""}
