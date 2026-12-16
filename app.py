"""Streamlit web page. It only talks to the backend:  API_URL=http://localhost:8000 streamlit run app.py"""
import json
import os

import altair as alt
import httpx
import pandas as pd
import streamlit as st

API = os.getenv("API_URL", "http://localhost:8000").rstrip("/")
HEADERS = {"X-API-Key": os.getenv("API_TOKEN", "")}
ICON = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
VERDICT = {"likely_attack": st.error, "suspicious": st.warning, "likely_benign": st.success}
STATUS = {"approved": "✅ Approved", "rejected": "❌ Rejected"}

st.set_page_config(page_title="Log Analysis Assistant", page_icon="🛡️", layout="wide")


def call(method, path, **kw):
    """Returns the decoded answer, or shows a readable message and stops."""
    try:
        r = httpx.request(method, API + path, headers=HEADERS, timeout=150, **kw)
    except httpx.HTTPError:
        st.error("The backend is not answering. On a free host it sleeps when unused and needs about a minute to wake up: "
                 "please wait and try again. On your own computer, start it with: uvicorn api:app --port 8000")
        st.stop()
    if r.status_code >= 400:
        try:
            msg = r.json()["detail"]
            msg = msg if isinstance(msg, str) else msg[0]["msg"]
        except (ValueError, KeyError, IndexError, TypeError):
            msg = "The backend is starting or had a problem. Please try again in a minute."
        st.error(msg)
        if r.status_code == 404:
            st.session_state.pop("data", None)
        st.stop()
    return r.json() if "json" in r.headers.get("content-type", "") else r.text


@st.cache_data(ttl=300, show_spinner=False)
def model_info():
    return call("GET", "/model")


st.title("🛡️ Cybersecurity Log Analysis Assistant")
st.caption("Finds suspicious behaviour in security logs, investigates it with AI agents and proposes safe next steps. "
           "It only reads logs. It never contacts an address and never carries out an action.")

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("1. Choose logs")
    source = st.radio("Logs", ["Demo logs", "Upload a CSV"], label_visibility="collapsed")
    up = None
    if source == "Demo logs":
        dataset = st.selectbox("Demo week", ["hard", "standard"],
                               format_func={"hard": "With disguised attacks", "standard": "Standard attacks only"}.get)
        seed = st.number_input("Week number (random seed)", 0, 100_000, 42)
    else:
        up = st.file_uploader("Log file (max 5 MB)", type="csv")
        st.caption("Needs these columns: timestamp, source_ip, username, event_type, status. Use made-up or public logs, not real private ones.")
    st.header("2. Choose a detector")
    detector = st.selectbox("Detector", ["hybrid", "rules", "autoencoder"], label_visibility="collapsed",
                            format_func={"hybrid": "Both (recommended)", "rules": "Rules only", "autoencoder": "Neural network only"}.get)
    with st.expander("Advanced settings"):
        sens = st.slider("Neural network alert level", 0.5, 10.0, 1.0, 0.5, help="Higher means fewer alerts. 1.0 is the tested setting.")
        bf = st.slider("Brute force: failed logins in 5 min", 3, 40, 10)
        cs = st.slider("Credential stuffing: accounts in 10 min", 3, 20, 6)
        probe = st.slider("Probing: 404s in 5 min", 5, 50, 15)
    settings = {"detector": detector, "sensitivity": sens, "bf_threshold": bf, "cs_unique_users": cs, "probe_threshold": probe}
    if st.button("Analyse logs", type="primary", width="stretch", disabled=source != "Demo logs" and up is None):
        with st.spinner("Analysing..."):
            data = (call("POST", "/analyze/demo", json=settings | {"dataset": dataset, "seed": int(seed)}) if source == "Demo logs"
                    else call("POST", "/analyze/upload", files={"file": (up.name, up.getvalue(), "text/csv")}, data={"settings": json.dumps(settings)}))
        st.session_state.update(data=data, reports={}, open_incident=None)

data = st.session_state.get("data")
if not data:
    st.info("Press **Analyse logs** on the left to start with a demo week.")
    a, b, c, d = st.columns(4)
    a.markdown("**1. Detect**\n\nNine rules catch known attacks. A neural network that learned normal behaviour catches unusual ones.")
    b.markdown("**2. Group**\n\nRelated alerts are joined into one incident, so you read one story.")
    c.markdown("**3. Investigate**\n\nAI agents search the logs for evidence, write a report and check it.")
    d.markdown("**4. Decide**\n\nYou approve or reject each proposed action. Nothing runs by itself.")
    st.stop()

incidents, alerts, aid = data["incidents"], data["alerts"], data["analysis_id"]
st.subheader(data["name"])
m = st.columns(4)
m[0].metric("Log events", f"{data['events']:,}")
m[1].metric("Alerts", len(alerts))
m[2].metric("Incidents", len(incidents))
m[3].metric("Critical or high", sum(i["severity"] in ("Critical", "High") for i in incidents))
tab_inv, tab_alerts, tab_charts, tab_model, tab_logs = st.tabs(["Incidents", "Alerts", "Charts", "How good is it?", "Logs"])


# ---------------------------------------------------------------- incidents + agents
def step_text(t):
    d = t["detail"]
    if t["action"] == "tool used":
        res = "; ".join(f"{k}: {v}" for k, v in d["result"].items())
        return f"used **{d['tool']}** ({d['why'] or 'no reason given'}). Result: {res[:330]}"
    if t["agent"] == "Triage" and isinstance(d, dict):
        return f"set priority **{d['priority']}**. Questions: {' '.join(d['questions'])}"
    if isinstance(d, dict):
        return f"{t['action']}: " + ", ".join(f"{k} {v}" for k, v in d.items())
    return f"{t['action']}: {'; '.join(d) if isinstance(d, list) else d}"


def show_report(r, iid):
    VERDICT[r["verdict"]](f"**{r['verdict_label']}** (priority {r['priority']}): {r['reason']}")
    for n in r["notes"]:
        st.warning(n)
    st.markdown("**What happened**\n" + "\n".join(f"- {x}" for x in r["what_happened"]))
    st.markdown("**Proposed actions: your decision**")
    st.caption("Approving only records your decision for the security team. Nothing is executed.")
    person = st.text_input("Your name", key="person", placeholder="Needed before you can decide")
    for act in call("GET", f"/analyses/{aid}/actions", params={"incident_id": iid}):
        c1, c2, c3 = st.columns([4, 1.5, 1.5], vertical_alignment="center")
        c1.markdown(f"{act['meaning']}: `{act['target']}`  \n{act['reason']}")
        if act["status"] != "pending":
            c2.markdown(STATUS[act["status"]])
            c3.caption(f"by {act['decided_by']}")
            continue
        for col, label, dec in ((c2, "Approve", "approved"), (c3, "Reject", "rejected")):
            if col.button(label, key=f"{dec}{act['id']}", disabled=len(person.strip()) < 2, width="stretch"):
                call("POST", f"/actions/{act['id']}/decision", json={"decision": dec, "person": person})
                st.rerun()
    with st.expander(f"How the agents worked ({len(r['trace'])} steps, {r['seconds']} s)"):
        for t in r["trace"]:
            st.markdown(f"{t['step']}. {'✔️' if t['ok'] else '⚠️'} **{t['agent']}** ({t['engine']}) {step_text(t)}")
    with st.expander(f"Verifier checks ({sum(c['ok'] for c in r['checks'])} of {len(r['checks'])} passed)"):
        for c in r["checks"]:
            st.markdown(f"{'✔️' if c['ok'] else '❌'} {c['check']}" + (f": {c['problem']}" if c["problem"] else ""))


with tab_inv:
    if not incidents:
        st.success("No suspicious behaviour found.")
    else:
        left, right = st.columns([1, 1.6], gap="large")
        with left:
            reports = st.session_state.setdefault("reports", {})
            label = {i["incident_id"]: f"{ICON[i['severity']]} {i['incident_id']} {'✓ ' if i['incident_id'] in reports else ''}· {i['title']}" for i in incidents}
            # Adding a tick changes the labels, and Streamlit then rebuilds the list: reopen the incident just investigated.
            opened = st.session_state.get("open_incident")
            iid = st.radio("Choose an incident (✓ = investigated)", list(label), format_func=label.get,
                           index=list(label).index(opened) if opened in label else 0)
        inc = next(i for i in incidents if i["incident_id"] == iid)
        with right:
            st.markdown(f"#### {inc['title']}")
            st.caption(f"{ICON[inc['severity']]} {inc['severity']} · {inc['start']} to {inc['end']} · {inc['stats']['events_in_evidence']} log events · MITRE ATT&CK: {'; '.join(inc['mitre'])}")
            for al in inc["alerts"]:
                st.markdown(f"- **{al['title']}:** {al['description']}")
            providers = ["offline"] + call("GET", "/health")["llm_providers"]
            c1, c2 = st.columns([1, 1], vertical_alignment="bottom")
            prov = c1.selectbox("Agents run on", providers, format_func=lambda p: "Offline decision rules" if p == "offline" else f"{p.title()} LLM",
                                help="Offline always works. An LLM appears here when its API key is set on the server.")
            if c2.button("Investigate with agents", type="primary", width="stretch"):
                with st.spinner("Agents are working..."):
                    reports[iid] = call("POST", f"/analyses/{aid}/incidents/{iid}/investigate", json={"provider": prov})
                st.session_state["open_incident"] = iid
                st.rerun()
            if iid in reports:
                show_report(reports[iid], iid)
    st.divider()
    if st.button("Prepare full report"):
        st.download_button("Download report (Markdown)", call("GET", f"/analyses/{aid}/report"), "security_report.md", "text/markdown")

# ---------------------------------------------------------------- alerts
with tab_alerts:
    if alerts:
        t = pd.DataFrame(alerts)
        t["ips"], t["users"] = t["ips"].map(lambda x: ", ".join(x[:4])), t["users"].map(lambda x: ", ".join(x[:4]))
        st.dataframe(t[["alert_id", "severity", "title", "start", "end", "ips", "users", "event_count", "description"]], hide_index=True)
    else:
        st.info("No alerts.")

# ---------------------------------------------------------------- charts
def bars(counts, unit, height=None):
    d = pd.DataFrame({"name": list(counts), unit: list(counts.values())})
    chart = alt.Chart(d).mark_bar().encode(
        x=alt.X(f"{unit}:Q", axis=alt.Axis(tickMinStep=1, format="d")),
        y=alt.Y("name:N", sort="-x", title=None, axis=alt.Axis(labelLimit=320)), tooltip=["name", unit])
    st.altair_chart(chart.properties(height=height) if height else chart, width="stretch")


with tab_charts:
    if data["failed_logins_per_hour"]:
        st.markdown("**Failed logins per hour**")
        d = pd.DataFrame({"time": pd.to_datetime(list(data["failed_logins_per_hour"])), "Failed logins": list(data["failed_logins_per_hour"].values())})
        st.altair_chart(alt.Chart(d).mark_line().encode(
            x=alt.X("time:T", title=None, axis=alt.Axis(format="%a %d %b", tickCount="day")), y="Failed logins:Q",
            tooltip=[alt.Tooltip("time:T", format="%d %b %H:%M"), "Failed logins"]).properties(height=260), width="stretch")
    a, b = st.columns(2)
    with a:
        if data["top_failing_addresses"]:
            st.markdown("**Addresses with the most failed logins**")
            bars(data["top_failing_addresses"], "Failed logins", 300)
    with b:
        if alerts:
            st.markdown("**Alerts by type**")
            bars(pd.Series([x["title"] for x in alerts]).value_counts().to_dict(), "Alerts", 300)

# ---------------------------------------------------------------- evaluation
with tab_model:
    ev = data["evaluation"]
    if ev:
        s, e, i = ev["scenario_level"], ev["event_level"], ev["incident_level"]
        st.markdown("#### This week")
        c = st.columns(3)
        c[0].metric("Planted attacks found", f"{s['detected']} of {s['planted']}")
        c[1].metric("Real incidents", f"{i['real']} of {i['incidents']}")
        c[2].metric("Normal events wrongly flagged", f"{(e['false_positive_rate'] or 0) * 100:.1f}%")
    info = model_info()
    st.markdown("#### Test on 20 other weeks the models never saw")
    for kind, title in (("hard", "Disguised attacks the rules were not written for"), ("standard", "Standard attacks the rules were written for")):
        d = info["comparison"]["sets"][kind]
        t = pd.DataFrame(d["overall"]).T[["attacks_caught", "precision", "recall", "f1", "false_positive_rate"]]
        t["false_positive_rate"] = t["false_positive_rate"].map(lambda x: f"{x * 100:.1f}%")
        st.markdown(f"**{title}**")
        st.dataframe(t.rename(columns={"attacks_caught": "Attacks caught", "precision": "Precision", "recall": "Recall", "f1": "F1", "false_positive_rate": "False alarms"}))
    st.caption("Precision, recall and F1 count one address on one day as one case. All data is synthetic, and the same team wrote the attacks and the detectors, so real results would be lower.")
    tr = info["training"]
    with st.expander("How the neural network was trained"):
        st.markdown(f"Autoencoder {tr['architecture']} ({tr['parameters']} parameters), trained in {tr['framework']} on {tr['train_rows']:,} normal "
                    f"address-days. Alert threshold: {tr['threshold_rule']} ({tr['validation_rows']:,} other normal address-days).")
        st.line_chart(pd.DataFrame(tr["loss_history"], columns=["Training loss", "Validation loss"]).rename_axis("Epoch"))

# ---------------------------------------------------------------- logs
with tab_logs:
    q = st.text_input("Find an address or account")
    res = call("GET", f"/analyses/{aid}/logs", params={"q": q, "limit": 500})
    st.caption(f"{res['matching']:,} matching events, first {len(res['rows'])} shown")
    st.dataframe(pd.DataFrame(res["rows"]), hide_index=True)
