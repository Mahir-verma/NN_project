"""The deployed NumPy model, its features and the hybrid pipeline."""
import numpy as np
import pytest

from data_generation.attack_variants import generate_hard
from neural_network.autoencoder import anomaly_alerts, load_model
from rules.detection import load_logs
from evaluation.evaluate import evaluate
from neural_network.features import NAMES, build_features, to_matrix
from data_generation.generate_logs import generate
from rules.pipeline import run_pipeline


@pytest.fixture(scope="module")
def hard():
    raw, truth, _ = generate_hard(301)
    return load_logs(raw), truth


def test_numpy_model_matches_pytorch():
    torch = pytest.importorskip("torch")
    from neural_network.train_autoencoder import make_net
    m, net = load_model(), make_net()
    linear = [x for x in net if isinstance(x, torch.nn.Linear)]
    with torch.no_grad():
        for layer, (W, b) in zip(linear, m.layers):
            layer.weight.copy_(torch.tensor(W)); layer.bias.copy_(torch.tensor(b))
        Z = np.random.default_rng(0).normal(size=(50, len(NAMES)))
        assert np.allclose(net(torch.tensor(Z, dtype=torch.float32)).numpy(), m.reconstruct(Z), atol=1e-4)


def test_most_normal_days_are_not_flagged():
    raw, truth = generate(999)
    X = build_features(load_logs(raw[~raw["event_id"].isin(truth["event_id"])]))
    assert (load_model().score(X) > 1).mean() < 0.05


def test_network_finds_disguised_attacks_that_rules_miss(hard):
    df, truth = hard
    found = {d: evaluate(df, *run_pipeline(df, detector=d), truth)["scenario_level"]["detected"] for d in ("rules", "autoencoder")}
    assert found["autoencoder"] == 5 and found["rules"] <= 1


def test_alert_explains_itself(hard):
    a = anomaly_alerts(hard[0])[0]
    assert a.details["anomaly_score"] > 1 and len(a.details["top_features"]) == 3 and a.event_ids


def test_hybrid_does_not_split_one_distributed_attack():
    raw, _ = generate(42)
    _, incidents = run_pipeline(load_logs(raw), detector="hybrid")
    assert sum(any(ip.startswith("192.0.2.5") for ip in i["ips"]) for i in incidents) == 1


def test_higher_level_gives_fewer_alerts(hard):
    assert len(anomaly_alerts(hard[0], sensitivity=10)) < len(anomaly_alerts(hard[0], sensitivity=1))
