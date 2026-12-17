"""The web page: the incident you investigate must stay open (it used to jump back to the first one)."""
import pytest
from fastapi.testclient import TestClient


def test_investigated_incident_stays_open(tmp_path, monkeypatch):
    testing = pytest.importorskip("streamlit.testing.v1")
    import httpx
    from ai_agents import llm  # noqa: F401  (reads .env first, so the keys can be cleared)
    for k in ("API_TOKEN", "GROQ_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY", "ENABLE_OLLAMA"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "app.db"))
    monkeypatch.setenv("API_URL", "http://testserver")
    import api
    client = TestClient(api.app)
    monkeypatch.setattr(httpx, "request", lambda method, url, timeout=None, **kw: client.request(method, url, **kw))

    page = testing.AppTest.from_file("../app.py", default_timeout=60).run()
    press = lambda label: next(b for b in page.button if b.label == label).click().run()
    incidents = lambda: next(r for r in page.radio if r.label.startswith("Choose an incident"))
    press("Analyse logs")
    for iid in ("INC-014", "INC-016"):
        incidents().set_value(iid).run()
        press("Investigate with agents")
        assert incidents().value == iid
        assert any("What happened" in m.value for m in page.markdown)
    assert not page.exception
