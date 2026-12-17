"""HTTP endpoints: main flow, bad input, approval rules and the access key."""
import pytest
from fastapi.testclient import TestClient

from ai_agents import llm  # noqa: F401  (reads .env now, so the fixture below can clear the keys)
from data_generation.generate_logs import generate

HEAD = "timestamp,source_ip,username,event_type,status\n"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    for k in ("API_TOKEN", "GROQ_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY", "ENABLE_OLLAMA"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    import api
    return TestClient(api.app)


def upload(client, content, **kw):
    return client.post("/analyze/upload", files={"file": ("x.csv", content, "text/csv")}, **kw)


def test_full_flow(client):
    a = client.post("/analyze/demo", json={"dataset": "hard", "seed": 5}).json()
    assert a["evaluation"]["scenario_level"]["detected"] == 14
    aid, iid = a["analysis_id"], a["incidents"][0]["incident_id"]
    r = client.post(f"/analyses/{aid}/incidents/{iid}/investigate", json={}).json()
    assert r["verified"] and all(x["status"] == "pending" for x in r["proposed_actions"])
    url = f"/actions/{r['proposed_actions'][0]['id']}/decision"
    d = client.post(url, json={"decision": "approved", "person": "Asha"}).json()
    assert d["status"] == "approved" and d["executed"] is False
    assert client.post(url, json={"decision": "rejected", "person": "Asha"}).status_code == 409      # decided only once
    client.post(f"/analyses/{aid}/incidents/{iid}/investigate", json={})                           # decision survives a re-run
    assert sum(x["status"] == "approved" for x in client.get(f"/analyses/{aid}/actions").json()) == 1
    assert "Asha" in client.get(f"/analyses/{aid}/report").text and len(client.get(f"/analyses/{aid}/audit").json()) == 4


def test_upload_of_a_real_file(client):
    raw, _ = generate(3)
    r = upload(client, raw.to_csv(index=False).encode(), data={"settings": '{"detector": "rules"}'})
    assert r.status_code == 200 and r.json()["evaluation"] is None and r.json()["incidents"]


@pytest.mark.parametrize("data", [b"", b"\xff\xfe\x00\x81", b"a,b\n1,2\n", HEAD.encode(), (HEAD + "oops,1.1.1.1,a,login,FAILED\n").encode(),
                                  (HEAD + ",1.1.1.1,a,login,FAILED\n").encode(), b'a,"b\n1'])
def test_bad_files_get_a_clear_message(client, data):
    r = upload(client, data)
    assert r.status_code == 422 and isinstance(r.json()["detail"], str)


def test_too_large_file(client):
    assert upload(client, b"x" * 5_000_001).status_code == 413


def test_mixed_time_zones_are_accepted(client):
    assert upload(client, (HEAD + "2026-01-01T00:00:00Z,1.1.1.1,a,login,FAILED\n2026-01-01T00:00:00+05:30,1.1.1.1,a,login,FAILED\n").encode()).status_code == 200


def test_unknown_things(client):
    assert client.get("/analyses/nope").status_code == 404
    assert client.post("/analyze/demo", json={"detector": "magic"}).status_code == 422
    aid = client.post("/analyze/demo", json={}).json()["analysis_id"]
    assert client.post(f"/analyses/{aid}/incidents/INC-001/investigate", json={"provider": "groq"}).status_code == 422


def test_access_key(client, monkeypatch):
    monkeypatch.setenv("API_TOKEN", "secret")
    assert client.get("/health").status_code == 200
    assert client.get("/model").status_code == 401
    assert client.get("/model", headers={"X-API-Key": "secret"}).status_code == 200


def test_daily_llm_limit(client, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "k"); monkeypatch.setenv("LLM_DAILY_LIMIT", "0")
    aid = client.post("/analyze/demo", json={}).json()["analysis_id"]
    assert client.post(f"/analyses/{aid}/incidents/INC-001/investigate", json={"provider": "groq"}).status_code == 429
