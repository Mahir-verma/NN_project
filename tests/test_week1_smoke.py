"""Week 1 - setup and smoke tests.

Question answered: is the project installed and wired up correctly?

These tests do NOT repeat tests/test_pipeline.py, test_agents.py, test_api.py or test_autoencoder.py.
They cover what those files assume but never check: dependencies, imports without PyTorch,
environment variables, the shipped data and model files, and the database file.

They need only `pip install -r requirements.txt pytest`, exactly like .github/workflows/tests.yml.
Run:  python -m pytest tests/test_week1_smoke.py -v
"""
import ast
import importlib
import importlib.util
import json
import os
import re
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]

LLM_KEYS = ("GROQ_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY", "ENABLE_OLLAMA", "API_TOKEN")


@pytest.fixture()
def no_keys(monkeypatch):
    """Remove every secret from the environment (llm.py may have loaded a local .env file)."""
    from ai_agents import llm  # noqa: F401  (import first, so a .env file is read before we clear the keys)
    for k in LLM_KEYS:
        monkeypatch.delenv(k, raising=False)


@pytest.fixture()
def client(no_keys, tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "week1.db"))
    from fastapi.testclient import TestClient
    import api
    return TestClient(api.app)


# ============================================================ 1. dependencies and project files
@pytest.mark.parametrize("module", ["pandas", "numpy", "fastapi", "uvicorn", "httpx", "streamlit", "dotenv", "altair",
                                    "multipart", "pydantic"])
def test_runtime_package_is_installed(module):
    assert importlib.util.find_spec(module) is not None, f"'{module}' is missing: pip install -r requirements.txt"


def test_python_is_new_enough():
    assert sys.version_info >= (3, 11), "README asks for Python 3.11 or newer"


def _requirement_names(filename):
    names = set()
    for line in (ROOT / filename).read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line and not line.startswith("-"):
            names.add(re.split(r"[<>=!~\[ ]", line, maxsplit=1)[0].lower())
    return names


def test_requirements_txt_lists_the_runtime_packages_only():
    names = _requirement_names("requirements.txt")
    assert {"pandas", "numpy", "fastapi", "uvicorn", "python-multipart", "httpx", "streamlit", "python-dotenv"} <= names
    # The deployed server must stay light: no PyTorch and no scikit-learn in the base requirements.
    assert not names & {"torch", "scikit-learn", "sklearn"}


def test_requirements_train_adds_training_packages_on_top_of_the_base_file():
    text = (ROOT / "requirements-train.txt").read_text(encoding="utf-8")
    assert "-r requirements.txt" in text
    assert {"torch", "scikit-learn", "pytest"} <= _requirement_names("requirements-train.txt")


@pytest.mark.parametrize("path", [
    "render.yaml", "requirements.txt", "requirements-train.txt", ".env.example", ".gitignore", "pytest.ini",
    ".github/workflows/tests.yml", ".streamlit/config.toml", "model/autoencoder.npz", "model/training.json",
    "results/comparison.json", "results/agents_offline.json", "data/logs.csv", "data/ground_truth.csv",
    "docs/REPORT.md", "docs/VIVA_GUIDE.md"])
def test_required_project_file_exists(path):
    assert (ROOT / path).is_file(), f"{path} is missing from the repository"


# ============================================================ 2. imports
SERVING_MODULES = ["rules.config", "rules.detection", "neural_network.features", "neural_network.autoencoder", "rules.incidents",
                   "rules.pipeline", "evaluation.evaluate", "data_generation.generate_logs", "data_generation.attack_variants",
                   "ai_agents.summarize", "ai_agents.tools", "ai_agents.llm", "ai_agents.agents", "backend.report",
                   "backend.store", "api"]
PROJECT_PACKAGES = {m.split(".")[0] for m in SERVING_MODULES}


@pytest.mark.parametrize("module", SERVING_MODULES)
def test_deployed_module_imports(module):
    importlib.import_module(module)


def test_server_starts_without_pytorch_or_scikit_learn():
    """Design claim in autoencoder.py: the deployed server does not need PyTorch. Checked in a fresh interpreter."""
    code = "import sys, api; print(any(m == 'torch' or m == 'sklearn' or m.startswith(('torch.', 'sklearn.')) for m in sys.modules))"
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)},
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-500:]
    assert out.stdout.strip() == "False"


def test_every_script_is_valid_python():
    """Includes app.py, main.py, train_autoencoder.py and compare_models.py, which cannot be imported without extra packages."""
    files = [f for folder in (".", "tests", *sorted(PROJECT_PACKAGES - {"api"})) for f in sorted((ROOT / folder).glob("*.py"))]
    assert len(files) >= 25
    for f in files:
        ast.parse(f.read_text(encoding="utf-8"), filename=str(f))


def test_web_page_only_talks_to_the_backend_through_http():
    """app.py must not import the analysis code: it only calls the API (README architecture)."""
    tree = ast.parse((ROOT / "app.py").read_text(encoding="utf-8"))
    imported = {n.names[0].name.split(".")[0] if isinstance(n, ast.Import) else (n.module or "").split(".")[0]
                for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))}
    assert not imported & PROJECT_PACKAGES, f"app.py imports backend modules: {imported & PROJECT_PACKAGES}"
    assert "httpx" in imported


def test_command_line_help_runs():
    out = subprocess.run([sys.executable, "main.py", "--help"], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0 and "--detector" in out.stdout and "--agents" in out.stdout


def test_log_generator_command_writes_both_files(tmp_path):
    out = subprocess.run([sys.executable, "-m", "data_generation.generate_logs", "--seed", "1", "--out", str(tmp_path)], cwd=ROOT,
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-500:]
    assert (tmp_path / "logs.csv").is_file() and (tmp_path / "ground_truth.csv").is_file()
    assert "scenarios" in out.stdout


# ============================================================ 3. environment variables and secrets
def test_no_llm_is_available_without_keys(no_keys):
    from ai_agents import llm
    assert llm.available() == []


def test_llm_available_lists_only_providers_that_have_a_key(no_keys, monkeypatch):
    from ai_agents import llm
    monkeypatch.setenv("GROQ_API_KEY", "k")
    assert llm.available() == ["groq"]
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    assert llm.available() == ["groq", "gemini"]
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")             # an empty value must not count as a key
    assert "anthropic" not in llm.available()
    monkeypatch.setenv("ENABLE_OLLAMA", "1")
    assert llm.available()[-1] == "ollama"


def test_asking_an_llm_without_a_key_gives_a_clear_error(no_keys):
    from ai_agents import llm
    with pytest.raises(llm.LLMError, match="GROQ_API_KEY is not set"):
        llm.ask_json("groq", "system", "user")
    with pytest.raises(llm.LLMError, match="unknown provider"):
        llm.ask_json("skynet", "system", "user")


def test_every_secret_the_code_reads_is_documented_in_env_example():
    from ai_agents import llm
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    wanted = {key for _, key, _ in llm.PROVIDERS.values() if key} | {"API_TOKEN", "API_URL", "LLM_MODEL", "LLM_DAILY_LIMIT"}
    missing = [k for k in sorted(wanted) if not re.search(rf"^{k}=", text, re.M)]
    assert not missing, f".env.example does not mention: {missing}"


def test_env_example_contains_no_real_secret():
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            name, value = line.split("=", 1)
            if name.endswith("_KEY") or name == "API_TOKEN":
                assert value.strip() == "", f"{name} has a value in .env.example"


def test_gitignore_keeps_secrets_and_local_databases_out_of_git():
    lines = {l.strip() for l in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()}
    assert {".env", "*.db", ".venv/", "__pycache__/"} <= lines


def test_health_endpoint_reports_no_llm_without_keys(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok", "llm_providers": []}


def test_model_endpoint_serves_everything_the_web_page_reads(client):
    """app.py's 'How good is it?' tab indexes these exact keys; a rename would break the page, not a test."""
    info = client.get("/model").json()
    assert set(info) == {"training", "comparison", "agents"}
    for key in ("architecture", "parameters", "framework", "train_rows", "validation_rows", "threshold_rule", "loss_history"):
        assert key in info["training"]
    for kind in ("standard", "hard"):
        overall = info["comparison"]["sets"][kind]["overall"]
        assert overall
        for row in overall.values():
            assert {"attacks_caught", "precision", "recall", "f1", "false_positive_rate"} <= set(row)


# ============================================================ 4. the shipped sample data
@pytest.fixture(scope="module")
def sample():
    return pd.read_csv(ROOT / "data" / "logs.csv"), pd.read_csv(ROOT / "data" / "ground_truth.csv")


def test_sample_logs_have_the_documented_columns(sample):
    from data_generation.generate_logs import COLUMNS
    logs, _ = sample
    assert list(logs.columns) == COLUMNS
    assert len(logs) >= 1000 and not logs[["timestamp", "source_ip", "username", "event_type", "status"]].isna().any().any()


def test_sample_logs_are_exactly_what_the_generator_makes_for_seed_42(sample):
    """If this fails, data/logs.csv was edited or regenerated with another seed; re-run `python main.py`."""
    import io
    from data_generation.generate_logs import generate
    expected = pd.read_csv(io.StringIO(generate(42)[0].to_csv(index=False)))
    pd.testing.assert_frame_equal(sample[0], expected)


def test_ground_truth_points_at_real_events(sample):
    logs, truth = sample
    assert list(truth.columns) == ["event_id", "attack_id", "attack_type"]
    assert logs["event_id"].is_unique and truth["event_id"].is_unique
    assert set(truth["event_id"]) <= set(logs["event_id"])
    assert truth["attack_id"].nunique() == 9 and not truth.isna().any().any()


def test_sample_logs_use_only_reserved_documentation_addresses(sample):
    """README privacy claim: RFC 5737 ranges only, so no real address is ever involved."""
    ok = ("198.51.100.", "203.0.113.", "192.0.2.")
    bad = [ip for ip in sample[0]["source_ip"].unique() if not ip.startswith(ok)]
    assert not bad, f"addresses outside the documentation ranges: {bad[:5]}"


def test_sample_logs_stay_inside_the_generated_week(sample):
    from rules.detection import load_logs
    from data_generation.generate_logs import DAYS, START
    df = load_logs(sample[0])
    assert df["timestamp"].min() >= pd.Timestamp(START)
    assert df["timestamp"].max() < pd.Timestamp(START) + pd.Timedelta(days=DAYS)


def test_load_logs_adds_the_helper_columns_the_rules_need(sample):
    from rules.detection import load_logs
    df = load_logs(sample[0])
    for col in ("is_failed_login", "is_success_login", "is_not_found"):
        assert df[col].dtype == bool and df[col].any()
    assert df["event_id"].is_unique and df["timestamp"].is_monotonic_increasing


# ============================================================ 5. the saved neural network
@pytest.fixture(scope="module")
def weights():
    return np.load(ROOT / "model" / "autoencoder.npz")


SHAPES = {"W0": (16, 10), "W1": (3, 16), "W2": (16, 3), "W3": (10, 16),
          "b0": (16,), "b1": (3,), "b2": (16,), "b3": (10,)}


def test_model_file_has_the_10_16_3_16_10_architecture(weights):
    assert int(weights["n_layers"]) == 4
    for name, shape in SHAPES.items():
        assert weights[name].shape == shape, name
    assert all(np.isfinite(weights[k]).all() for k in list(SHAPES) + ["mean", "std"])


def test_model_scaling_values_are_usable(weights):
    assert weights["mean"].shape == weights["std"].shape == (10,)
    assert (weights["std"] >= 0.05).all(), "train_autoencoder.py floors the spread at 0.05"
    assert float(weights["threshold"]) > 0


def test_model_features_match_the_features_module_and_training_record(weights):
    from neural_network.features import NAMES
    meta = json.loads((ROOT / "model" / "training.json").read_text(encoding="utf-8"))
    assert [str(n) for n in weights["features"]] == NAMES == meta["features"]


def test_parameter_count_is_461_and_matches_the_training_record(weights):
    meta = json.loads((ROOT / "model" / "training.json").read_text(encoding="utf-8"))
    total = sum(weights[k].size for k in SHAPES)
    assert total == 461 == meta["parameters"]


def test_training_record_agrees_with_the_weights_file(weights):
    meta = json.loads((ROOT / "model" / "training.json").read_text(encoding="utf-8"))
    hist = meta["loss_history"]
    assert meta["architecture"].startswith("10-16-3-16-10")
    assert meta["epochs_run"] == len(hist) > 0
    assert meta["threshold"] == round(float(weights["threshold"]), 4)
    assert meta["best_validation_loss"] == pytest.approx(min(v for _, v in hist), abs=1e-4)
    assert all(len(pair) == 2 for pair in hist)


def test_model_loads_and_scores_the_sample_week_without_pytorch(sample):
    from neural_network.autoencoder import load_model
    from rules.detection import load_logs
    from neural_network.features import build_features
    X = build_features(load_logs(sample[0]))
    score = load_model().score(X)
    assert score.shape == (len(X),) and np.isfinite(score).all() and (score >= 0).all()
    assert load_model() is load_model(), "load_model() should be cached"


def test_model_refuses_to_load_when_the_feature_list_changed(weights, tmp_path):
    from neural_network.autoencoder import Autoencoder
    arrays = {k: weights[k] for k in weights.files}
    arrays["features"] = np.array(["renamed"] + [str(n) for n in weights["features"]][1:])
    bad = tmp_path / "bad_model.npz"
    np.savez(bad, **arrays)
    with pytest.raises(ValueError, match="different features"):
        Autoencoder(str(bad))


# ============================================================ 6. configuration defaults and the database file
def test_default_thresholds_match_the_readme_and_report():
    from rules.config import SEVERITIES, Config
    c = Config()
    assert (c.bf_threshold, c.bf_window_min) == (10, 5)
    assert (c.cs_unique_users, c.cs_window_min) == (6, 10)
    assert (c.slow_threshold, c.slow_window_min) == (12, 360)
    assert (c.dist_unique_ips, c.dist_window_min) == (8, 10)
    assert (c.breach_min_failures, c.breach_lookback_min, c.breach_followon_min) == (10, 15, 30)
    assert (c.off_hours_start, c.off_hours_end) == (0, 5)
    assert set(c.privileged_users) == {"admin", "root", "svc_backup", "dbadmin"}
    assert (c.probe_threshold, c.probe_window_min) == (15, 5)
    assert (c.exfil_min_bytes, c.exfil_robust_z) == (20_000_000, 5.0)
    assert (c.travel_window_min, c.incident_gap_min) == (60, 60)
    assert SEVERITIES == ["Low", "Medium", "High", "Critical"]
    assert set(c.to_dict()) == set(Config.__dataclass_fields__)


def test_database_is_created_on_first_use_with_both_tables(tmp_path, monkeypatch):
    from backend import store
    db = tmp_path / "fresh.db"
    monkeypatch.setenv("DB_PATH", str(db))
    assert not db.exists()
    store.audit("analysis-1", "analysis", "smoke test")
    assert db.is_file()
    with closing(sqlite3.connect(db)) as con:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"actions", "audit"} <= tables
    rows = store.audit_log("analysis-1")
    assert len(rows) == 1 and rows[0]["event"] == "analysis" and rows[0]["detail"] == "smoke test"
    assert store.list_actions("analysis-1") == []
