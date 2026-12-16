"""SQLite storage for proposed actions, human decisions and the audit log.

Log files are NOT stored here: they stay in memory only and disappear when the server restarts.
On a free host the disk is also temporary, so download the report if you need to keep a decision.
"""
from __future__ import annotations

import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone

DB = os.getenv("DB_PATH", "app.db")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _db():
    con = sqlite3.connect(os.getenv("DB_PATH", DB), timeout=10)
    con.row_factory = sqlite3.Row
    con.executescript("""
        CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, analysis_id TEXT, incident_id TEXT, action TEXT, meaning TEXT,
            target TEXT, reason TEXT, status TEXT, decided_by TEXT, comment TEXT, decided_at TEXT);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, time TEXT, analysis_id TEXT, event TEXT, detail TEXT);""")
    return con


def audit(analysis_id, event, detail=""):
    with closing(_db()) as con, con:
        con.execute("INSERT INTO audit(time,analysis_id,event,detail) VALUES(?,?,?,?)", (_now(), analysis_id, event, detail))


def save_actions(analysis_id, incident_id, actions) -> list:
    """Replaces undecided proposals from an earlier run; decisions already taken are kept."""
    with closing(_db()) as con, con:
        con.execute("DELETE FROM actions WHERE analysis_id=? AND incident_id=? AND status='pending'", (analysis_id, incident_id))
        decided = {(r["action"], r["target"]) for r in con.execute("SELECT action,target FROM actions WHERE analysis_id=? AND incident_id=?", (analysis_id, incident_id))}
        for a in actions:
            if (a["action"], a["target"]) not in decided:
                con.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?,'pending',NULL,NULL,NULL)",
                            (uuid.uuid4().hex[:12], analysis_id, incident_id, a["action"], a["meaning"], a["target"], a["reason"]))
    return list_actions(analysis_id, incident_id)


def list_actions(analysis_id, incident_id=None) -> list:
    q, p = "SELECT * FROM actions WHERE analysis_id=?", [analysis_id]
    if incident_id:
        q, p = q + " AND incident_id=?", p + [incident_id]
    with closing(_db()) as con:
        return [dict(r) for r in con.execute(q + " ORDER BY rowid", p)]


def decide(action_id, decision, person, comment=""):
    """Records a decision once. Returns the row, or None if it is unknown or already decided."""
    with closing(_db()) as con, con:
        done = con.execute("UPDATE actions SET status=?,decided_by=?,comment=?,decided_at=? WHERE id=? AND status='pending'",
                           (decision, person, comment, _now(), action_id)).rowcount
        row = con.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
    return dict(row) if done and row else None


def audit_log(analysis_id, limit=100) -> list:
    with closing(_db()) as con:
        return [dict(r) for r in con.execute("SELECT time,event,detail FROM audit WHERE analysis_id=? ORDER BY id DESC LIMIT ?", (analysis_id, limit))]
