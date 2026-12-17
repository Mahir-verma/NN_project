"""Render the final Markdown report (incident summaries + evaluation tables)."""
from __future__ import annotations

from datetime import datetime

from rules.config import SEVERITIES


def _pct(x):
    return "n/a" if x is None else f"{x * 100:.1f}%"


def evaluation_markdown(results: list) -> str:
    """`results` = list of evaluate() dicts (e.g. one per severity floor)."""
    out = ["## Evaluation against ground truth", "",
           "| Alerts counted | Event precision | Event recall | Event FP rate | Scenario recall | Alert precision | Incidents (real / total) |",
           "|---|---|---|---|---|---|---|"]
    for r in results:
        e, s, a, i = r["event_level"], r["scenario_level"], r["alert_level"], r["incident_level"]
        label = "All severities" if r["min_severity"] == "Low" else f"{r['min_severity']} and above"
        out.append(f"| {label} | {_pct(e['precision'])} | {_pct(e['recall'])} | {_pct(e['false_positive_rate'])} | "
                   f"{s['detected']}/{s['planted']} ({_pct(s['recall'])}) | {_pct(a['precision'])} | {i['real']}/{i['incidents']} |")
    base = results[0]
    out += ["", "### Per-scenario detection", "", "| Attack | Type | Events | Flagged | Detected | Detected by |", "|---|---|---|---|---|---|"]
    for s in base["scenarios"]:
        out.append(f"| {s['attack_id']} | {s['attack_type']} | {s['events']} | {s['events_flagged']} | "
                   f"{'yes' if s['detected'] else 'NO'} | {s['detected_by']} |")
    if base["false_alarm_alerts"]:
        out += ["", "### False-alarm alerts (benign behaviour that was flagged)", ""]
        out += [f"- {f['alert_id']} [{f['severity']}] {f['rule']}: {f['description']}" for f in base["false_alarm_alerts"]]
    out += ["", "> The data is synthetic and the rules were written alongside the generator, so high recall is expected. "
                "Treat the false-alarm rows as the more informative result."]
    return "\n".join(out)


def render_report(incidents: list, summaries: dict, eval_results: list | None, n_events: int, n_alerts: int) -> str:
    counts = {s: sum(1 for i in incidents if i["severity"] == s) for s in SEVERITIES}
    out = ["# Cybersecurity Log Analysis Report", "",
           f"Generated {datetime.now():%Y-%m-%d %H:%M}. Defensive, read-only analysis. No action was executed.", "",
           f"- Log events analysed: **{n_events:,}**", f"- Alerts raised: **{n_alerts}**",
           f"- Incidents: **{len(incidents)}** (" + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES)) + ")", "",
           "| ID | Severity | Incident | Window | Alerts |", "|---|---|---|---|---|"]
    for i in incidents:
        out.append(f"| {i['incident_id']} | {i['severity']} | {i['title']} | {i['start']} to {i['end'][11:] if i['start'][:10] == i['end'][:10] else i['end']} | {len(i['alerts'])} |")
    out += ["", "## Incident summaries", ""]
    for i in incidents:
        sm = summaries.get(i["incident_id"], {})
        out += [f"### {i['incident_id']} - {i['title']}", f"*Severity: {i['severity']} | Rules: {', '.join(i['rules'])} | Summary source: {sm.get('source', 'n/a')}*", ""]
        if sm.get("note"):
            out += [f"_Note: {sm['note']}_", ""]
        out += [sm.get("text", "(no summary)"), ""]
    if eval_results:
        out += [evaluation_markdown(eval_results), ""]
    return "\n".join(out)
