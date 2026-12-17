"""FastAPI backend.   uvicorn api:app --port 8000     (interactive docs at /docs)"""
from __future__ import annotations

import io
import json
import os
import secrets
import threading
import uuid
from collections import OrderedDict
from datetime import date
from typing import Literal

import pandas as pd
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import PlainTextResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field, ValidationError

from ai_agents import llm
from backend import store
from ai_agents.agents import investigate_incident, report_markdown
from data_generation.attack_variants import generate_hard
from rules.config import Config
from rules.detection import load_logs
from evaluation.evaluate import evaluate
from data_generation.generate_logs import generate
from rules.pipeline import run_pipeline
from backend.report import render_report
from ai_agents.summarize import summarize_incident

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_BYTES, MAX_ROWS, MAX_ANALYSES = 5_000_000, 50_000, 10

app = FastAPI(title="Cybersecurity Log Analysis Assistant API", version="2.0",
              description="Defensive, read-only log analysis. It never contacts the addresses it analyses and never executes the actions it proposes.")
_header = APIKeyHeader(name="X-API-Key", auto_error=False)
_lock = threading.Lock()
_analyses: OrderedDict = OrderedDict()
_llm_use = {"day": None, "count": 0}


def check_key(key: str | None = Depends(_header)):
    """Active only when the API_TOKEN environment variable is set (do this when deployed)."""
    token = os.getenv("API_TOKEN")
    if token and not secrets.compare_digest((key or "").encode(), token.encode()):
        raise HTTPException(401, "Missing or wrong X-API-Key header.")


SECURED = [Depends(check_key)]


class Settings(BaseModel):
    detector: Literal["rules", "autoencoder", "hybrid"] = "hybrid"
    sensitivity: float = Field(1.0, ge=0.3, le=20, description="Neural-network alert level. 1.0 is the validated threshold.")
    bf_threshold: int = Field(10, ge=3, le=40)
    cs_unique_users: int = Field(6, ge=3, le=20)
    probe_threshold: int = Field(15, ge=5, le=50)


class DemoRequest(Settings):
    dataset: Literal["standard", "hard"] = "hard"
    seed: int = Field(42, ge=0, le=100_000)


class InvestigateRequest(BaseModel):
    provider: str = "offline"


class Decision(BaseModel):
    decision: Literal["approved", "rejected"]
    person: str = Field(min_length=2, max_length=60)
    comment: str = Field("", max_length=300)


def get_analysis(aid: str) -> dict:
    with _lock:
        a = _analyses.get(aid)
        if a:
            _analyses.move_to_end(aid)
    if not a:
        raise HTTPException(404, "This analysis is no longer in memory. Please run it again.")
    return a


def get_incident(a, iid):
    inc = next((i for i in a["incidents"] if i["incident_id"] == iid), None)
    if not inc:
        raise HTTPException(404, f"No incident {iid} in this analysis.")
    return inc


def analyse(raw, truth, s: Settings, name) -> dict:
    try:
        df = load_logs(raw)
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, str(exc)) from None
    if df.empty:
        raise HTTPException(422, "The file has column names but no log rows.")
    cfg = Config(bf_threshold=s.bf_threshold, cs_unique_users=s.cs_unique_users, probe_threshold=s.probe_threshold)
    alerts, incidents = run_pipeline(df, cfg, s.detector, s.sensitivity)
    aid = uuid.uuid4().hex[:16]
    a = {"id": aid, "name": name, "df": df, "alerts": alerts, "incidents": incidents, "truth": truth, "reports": {},
         "settings": s.model_dump()}
    with _lock:
        _analyses[aid] = a
        while len(_analyses) > MAX_ANALYSES:
            _analyses.popitem(last=False)
    store.audit(aid, "analysis", f"{name}: {len(df)} events, {len(alerts)} alerts, {len(incidents)} incidents ({s.detector})")
    return overview(a)


def overview(a) -> dict:
    df, failed = a["df"], a["df"][a["df"]["is_failed_login"]]
    hourly = failed.set_index("timestamp").resample("1h").size() if len(failed) and df["timestamp"].max() - df["timestamp"].min() < pd.Timedelta(days=60) else pd.Series(dtype=int)
    return {"analysis_id": a["id"], "name": a["name"], "settings": a["settings"], "events": len(df),
            "first_event": str(df["timestamp"].min()), "last_event": str(df["timestamp"].max()),
            "alerts": [x.to_dict() for x in a["alerts"]],
            "incidents": [{k: v for k, v in i.items() if k != "event_ids"} for i in a["incidents"]],
            "failed_logins_per_hour": {str(k): int(v) for k, v in hourly.items()},
            "top_failing_addresses": {k: int(v) for k, v in failed["source_ip"].value_counts().head(10).items()},
            "evaluation": evaluate(df, a["alerts"], a["incidents"], a["truth"]) if a["truth"] is not None else None}


@app.get("/health", tags=["status"])
def health():
    return {"status": "ok", "llm_providers": llm.available()}


@app.get("/model", tags=["status"], dependencies=SECURED)
def model_info():
    """How the neural network was trained and how it compares with the alternatives."""
    out = {}
    for key, path in {"training": "model/training.json", "comparison": "results/comparison.json", "agents": "results/agents_offline.json"}.items():
        with open(os.path.join(HERE, path)) as f:
            out[key] = json.load(f)
    return out


@app.post("/analyze/demo", tags=["analysis"], dependencies=SECURED)
def analyze_demo(req: DemoRequest):
    """Generate a synthetic week and analyse it. 'hard' adds attacks the rules were not designed for."""
    raw, truth = generate(req.seed) if req.dataset == "standard" else generate_hard(req.seed, standard_attacks=True)[:2]
    return analyse(raw, truth, req, f"Synthetic week {req.seed} ({req.dataset})")


@app.post("/analyze/upload", tags=["analysis"], dependencies=SECURED)
def analyze_upload(file: UploadFile = File(...), settings: str = Form("{}")):
    """Analyse a CSV file (max 5 MB, 50,000 rows). `settings` is optional JSON with the fields of Settings."""
    try:
        s = Settings.model_validate_json(settings)
    except ValidationError as exc:
        raise HTTPException(422, f"Invalid settings: {exc.errors()[0]['msg']}") from None
    data = file.file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "The file is larger than 5 MB.")
    if not data.strip():
        raise HTTPException(422, "The file is empty.")
    try:
        raw = pd.read_csv(io.BytesIO(data), nrows=MAX_ROWS + 1)
    except UnicodeDecodeError:
        raise HTTPException(422, "This is not a text CSV file. Save it as CSV (UTF-8) and try again.") from None
    except (pd.errors.ParserError, pd.errors.EmptyDataError, ValueError):
        raise HTTPException(422, "The file could not be read as a CSV table.") from None
    if len(raw) > MAX_ROWS:
        raise HTTPException(413, "The file has more than 50,000 rows.")
    return analyse(raw, None, s, (file.filename or "upload.csv")[:80])


@app.get("/analyses/{aid}", tags=["analysis"], dependencies=SECURED)
def read_analysis(aid: str):
    return overview(get_analysis(aid))


@app.get("/analyses/{aid}/logs", tags=["analysis"], dependencies=SECURED)
def read_logs(aid: str, q: str = Query("", max_length=60), limit: int = Query(200, ge=1, le=1000)):
    df = get_analysis(aid)["df"]
    if q:
        df = df[df["source_ip"].str.contains(q, case=False, regex=False) | df["username"].str.contains(q, case=False, regex=False)]
    cols = ["event_id", "timestamp", "source_ip", "username", "event_type", "status", "endpoint", "http_status", "bytes_sent", "country"]
    return {"matching": len(df), "rows": df[cols].head(limit).assign(timestamp=lambda d: d["timestamp"].astype(str)).to_dict("records")}


@app.post("/analyses/{aid}/incidents/{iid}/investigate", tags=["agents"], dependencies=SECURED)
def investigate(aid: str, iid: str, req: InvestigateRequest):
    """Run Triage -> Investigator -> Report Writer -> Verifier. Proposed actions start as 'pending'."""
    a = get_analysis(aid)
    inc = get_incident(a, iid)
    if req.provider != "offline" and req.provider not in llm.available():
        raise HTTPException(422, f"'{req.provider}' is not set up on this server. Available: offline{''.join(', ' + p for p in llm.available())}.")
    if req.provider != "offline":
        with _lock:
            if _llm_use["day"] != date.today():
                _llm_use.update(day=date.today(), count=0)
            if _llm_use["count"] >= int(os.getenv("LLM_DAILY_LIMIT", "50")):
                raise HTTPException(429, "The daily limit for AI-written investigations is used up. Choose 'offline' instead.")
            _llm_use["count"] += 1
    result = investigate_incident(a["df"], inc, req.provider)
    a["reports"][iid] = result
    result["proposed_actions"] = store.save_actions(aid, iid, result["actions"])
    store.audit(aid, "investigation", f"{iid}: {result['verdict']} ({result['engine']}), verified={result['verified']}")
    return result


@app.get("/analyses/{aid}/actions", tags=["human approval"], dependencies=SECURED)
def read_actions(aid: str, incident_id: str | None = None):
    return store.list_actions(aid, incident_id)


@app.post("/actions/{action_id}/decision", tags=["human approval"], dependencies=SECURED)
def decide(action_id: str, d: Decision):
    """Record a person's decision. Nothing is executed: approval is a record for the security team."""
    row = store.decide(action_id, d.decision, d.person.strip(), d.comment.strip())
    if not row:
        raise HTTPException(409, "This action does not exist or was already decided.")
    store.audit(row["analysis_id"], d.decision, f"{row['action']} on {row['target']} by {row['decided_by']}")
    return row | {"executed": False}


@app.get("/analyses/{aid}/audit", tags=["human approval"], dependencies=SECURED)
def read_audit(aid: str):
    return store.audit_log(aid)


@app.get("/analyses/{aid}/report", tags=["analysis"], dependencies=SECURED, response_class=PlainTextResponse)
def read_report(aid: str):
    """Full Markdown report: agent reports where available, otherwise the quick summary, plus decisions."""
    a = get_analysis(aid)
    sums = {}
    for i in a["incidents"]:
        r = a["reports"].get(i["incident_id"])
        sums[i["incident_id"]] = ({"text": report_markdown(r), "source": f"agents ({r['engine']})", "note": ""} if r else summarize_incident(i))
    ev = [evaluate(a["df"], a["alerts"], a["incidents"], a["truth"], f) for f in ("Low", "Medium")] if a["truth"] is not None else None
    text = render_report(a["incidents"], sums, ev, len(a["df"]), len(a["alerts"]))
    acts = store.list_actions(aid)
    if acts:
        text += "\n## Human decisions\n\n| Incident | Action | Target | Decision | By | Time |\n|---|---|---|---|---|---|\n"
        esc = lambda x: str(x or "-").replace("|", "/").replace("\n", " ")
        text += "\n".join("| " + " | ".join(esc(x[k]) for k in ("incident_id", "meaning", "target", "status", "decided_by", "decided_at")) + " |" for x in acts) + "\n"
    return text
