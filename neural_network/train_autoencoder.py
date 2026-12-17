"""Train the autoencoder with PyTorch.

    pip install -r requirements-train.txt
    python -m neural_network.train_autoencoder

The network learns to copy NORMAL days through a narrow 3-number bottleneck. Attack days do not follow
the normal pattern, so they are copied badly: a large copying error means 'unusual'.

Data split (different generator seeds, no overlap):
    train       seeds 100-129   normal traffic only
    validation  seeds 200-214   normal traffic only -> early stopping and threshold (99th percentile)
    test        seeds 300-319   used only in compare_models.py
"""
from __future__ import annotations

import json
import os
import time

import numpy as np
import pandas as pd
import torch
from torch import nn

from rules.detection import load_logs
from neural_network.features import NAMES, build_features, to_matrix
from data_generation.generate_logs import generate

TRAIN_SEEDS, VAL_SEEDS = range(100, 130), range(200, 215)
HIDDEN, BOTTLENECK, MAX_EPOCHS, PATIENCE, LR, BATCH = 16, 3, 400, 30, 1e-3, 64
QUANTILE = 0.99
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def normal_features(seeds):
    out = []
    for s in seeds:
        raw, truth = generate(s)
        out.append(build_features(load_logs(raw[~raw["event_id"].isin(truth["event_id"])])))
    return pd.concat(out)


def make_net(n=len(NAMES), hidden=HIDDEN, bottleneck=BOTTLENECK):
    return nn.Sequential(nn.Linear(n, hidden), nn.ReLU(), nn.Linear(hidden, bottleneck), nn.ReLU(),
                         nn.Linear(bottleneck, hidden), nn.ReLU(), nn.Linear(hidden, n))


def fit(Ztr, Zva, bottleneck=BOTTLENECK, seed=0):
    torch.manual_seed(seed)
    net = make_net(bottleneck=bottleneck)
    opt, loss_fn = torch.optim.Adam(net.parameters(), lr=LR), nn.MSELoss()
    tr, va = torch.tensor(Ztr, dtype=torch.float32), torch.tensor(Zva, dtype=torch.float32)
    best, best_state, wait, hist = float("inf"), None, 0, []
    for epoch in range(MAX_EPOCHS):
        net.train()
        perm = torch.randperm(len(tr))
        for i in range(0, len(tr), BATCH):
            x = tr[perm[i:i + BATCH]]
            opt.zero_grad(); loss = loss_fn(net(x), x); loss.backward(); opt.step()
        net.eval()
        with torch.no_grad():
            hist.append((float(loss_fn(net(tr), tr)), float(loss_fn(net(va), va))))
        if hist[-1][1] < best - 1e-5:
            best, best_state, wait = hist[-1][1], {k: v.clone() for k, v in net.state_dict().items()}, 0
        else:
            wait += 1
            if wait >= PATIENCE:
                break
    net.load_state_dict(best_state)
    return net, hist


def export(net, mean, std, threshold, path):
    linear = [m for m in net if isinstance(m, nn.Linear)]
    arrays = {f"W{i}": m.weight.detach().numpy().astype(float) for i, m in enumerate(linear)}
    arrays |= {f"b{i}": m.bias.detach().numpy().astype(float) for i, m in enumerate(linear)}
    np.savez(path, mean=mean, std=std, threshold=threshold, n_layers=len(linear), features=np.array(NAMES), **arrays)


def prepare():
    Xtr, Xva = to_matrix(normal_features(TRAIN_SEEDS)), to_matrix(normal_features(VAL_SEEDS))
    mean, std = Xtr.mean(0), np.maximum(Xtr.std(0), 0.05)   # floor: near-constant features must not explode
    return (Xtr - mean) / std, (Xva - mean) / std, mean, std


def val_threshold(net, Zva):
    with torch.no_grad():
        e = ((net(torch.tensor(Zva, dtype=torch.float32)).numpy() - Zva) ** 2).mean(1)
    return float(np.quantile(e, QUANTILE))


def main():
    t0 = time.time()
    torch.set_num_threads(1)
    Ztr, Zva, mean, std = prepare()
    net, hist = fit(Ztr, Zva)
    thr = val_threshold(net, Zva)
    os.makedirs(f"{HERE}/model", exist_ok=True)
    export(net, mean, std, thr, f"{HERE}/model/autoencoder.npz")
    meta = {"architecture": f"{len(NAMES)}-{HIDDEN}-{BOTTLENECK}-{HIDDEN}-{len(NAMES)}, ReLU",
            "parameters": sum(p.numel() for p in net.parameters()), "framework": f"PyTorch {torch.__version__.split('+')[0]}",
            "loss": "mean squared error", "optimizer": f"Adam, lr {LR}, batch {BATCH}",
            "train_rows": len(Ztr), "validation_rows": len(Zva), "epochs_run": len(hist),
            "final_train_loss": round(hist[-1][0], 4), "best_validation_loss": round(min(h[1] for h in hist), 4),
            "threshold": round(thr, 4), "threshold_rule": "99th percentile of validation error",
            "features": NAMES, "training_seconds": round(time.time() - t0, 1)}
    with open(f"{HERE}/model/training.json", "w") as f:
        json.dump(meta | {"loss_history": [[round(a, 4), round(b, 4)] for a, b in hist]}, f, indent=1)
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
