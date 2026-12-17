"""Compare the approaches on test weeks that no model was trained or tuned on (seeds 300-319).

    pip install -r requirements-train.txt
    python -m evaluation.compare_models

Unit of scoring: one (source IP, day). It is 'attack' if it contains at least one attack event, and
'flagged' if any alert's evidence falls on it. Every approach is scored on exactly the same rows.

Two test sets:
    standard  the nine attacks the rules were written for
    hard      five evasive attacks paced to stay under the rules + four benign-but-unusual days
"""
from __future__ import annotations

import json
import os

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from neural_network import train_autoencoder as T
from data_generation.attack_variants import generate_hard
from neural_network.autoencoder import load_model
from rules.detection import load_logs, run_all_rules
from neural_network.features import build_features, to_matrix
from data_generation.generate_logs import generate

TEST_SEEDS = range(300, 320)
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def scenario(s, kind):
    if kind == "standard":
        raw, truth = generate(s)
        return load_logs(raw), truth, pd.DataFrame(columns=["event_id", "note"])
    raw, truth, notes = generate_hard(s)
    return load_logs(raw), truth, notes


def day_keys(df, ids):
    sub = df[df["event_id"].isin(ids)]
    return set(zip(sub["source_ip"], sub["timestamp"].dt.floor("D")))


def metrics(flag, y):
    flag, y = np.asarray(flag, bool), np.asarray(y, bool)
    tp, fp, fn, tn = int((flag & y).sum()), int((flag & ~y).sum()), int((~flag & y).sum()), int((~flag & ~y).sum())
    p, r = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 3), "recall": round(r, 3),
            "f1": round(2 * p * r / max(p + r, 1e-9), 3), "false_positive_rate": round(fp / max(fp + tn, 1), 4)}


def main():
    Ztr, Zva, mean, std = T.prepare()
    ae = load_model()
    forest = IsolationForest(n_estimators=200, random_state=0).fit(Ztr)
    f_thr = np.quantile(-forest.score_samples(Zva), T.QUANTILE)        # same 99% rule as the autoencoder

    result = {"unit": "one source IP on one day", "test_seeds": f"{TEST_SEEDS.start}-{TEST_SEEDS.stop - 1}", "sets": {}}
    cached = {}
    for kind in ("standard", "hard"):
        rows, caught, benign = [], {}, {}
        for s in TEST_SEEDS:
            df, truth, notes = scenario(s, kind)
            X = build_features(df)
            attack_days = day_keys(df, set(truth["event_id"]))
            rule_days = day_keys(df, {e for a in run_all_rules(df) for e in a.event_ids})
            flags = pd.DataFrame(index=X.index)
            flags["y"] = [k in attack_days for k in X.index]
            flags["Rules only"] = [k in rule_days for k in X.index]
            flags["Isolation Forest"] = -forest.score_samples((to_matrix(X) - mean) / std) > f_thr
            flags["Autoencoder"] = ae.score(X) > 1
            flags["Hybrid (rules + autoencoder)"] = flags["Rules only"] | flags["Autoencoder"]
            names = [c for c in flags if c != "y"]
            rows.append(flags)
            cached.setdefault(kind, []).append((X, flags["y"].to_numpy()))
            for (aid, atype), g in truth.groupby(["attack_id", "attack_type"]):
                keys = list(day_keys(df, set(g["event_id"])))
                for n in names:
                    caught.setdefault(f"{aid} {atype}", {}).setdefault(n, []).append(bool(flags.loc[keys, n].any()))
            for note, g in notes.groupby("note"):
                keys = [k for k in day_keys(df, set(g["event_id"])) if k not in attack_days]
                for n in names:
                    if keys:
                        benign.setdefault(note, {}).setdefault(n, []).append(bool(flags.loc[keys, n].any()))
        allf = pd.concat(rows)
        result["sets"][kind] = {
            "ip_days": len(allf), "attack_ip_days": int(allf["y"].sum()),
            "overall": {n: metrics(allf[n], allf["y"]) for n in names},
            "attacks_caught": {k: {n: f"{sum(v)}/{len(v)}" for n, v in d.items()} for k, d in caught.items()},
            "benign_flagged": {k: {n: f"{sum(v)}/{len(v)}" for n, v in d.items()} for k, d in benign.items()}}
        n_att = {n: [x for d in caught.values() for x in d[n]] for n in names}
        for n in names:
            result["sets"][kind]["overall"][n]["attacks_caught"] = f"{sum(n_att[n])}/{len(n_att[n])}"

    # Model-setting comparison. Size 3 was fixed after a small early trial, before this test was run. It was not
    # picked from this table. (Size 6 has a lower validation loss because a wide middle simply copies its input.)
    result["bottleneck"] = []
    for size in (1, 3, 6):
        net, hist = T.fit(Ztr, Zva, bottleneck=size)
        thr = T.val_threshold(net, Zva)
        import torch
        out = {"bottleneck": size, "validation_loss": round(min(h[1] for h in hist), 4)}
        for kind, data in cached.items():
            F, Y = [], []
            for X, y in data:
                Z = (to_matrix(X) - mean) / std
                with torch.no_grad():
                    R = net(torch.tensor(Z, dtype=torch.float32)).numpy()
                F.append(((R - Z) ** 2).mean(1) > thr); Y.append(y)
            m = metrics(np.concatenate(F), np.concatenate(Y))
            out[f"{kind}_f1"], out[f"{kind}_recall"] = m["f1"], m["recall"]
        result["bottleneck"].append(out)

    os.makedirs(f"{HERE}/results", exist_ok=True)
    with open(f"{HERE}/results/comparison.json", "w") as f:
        json.dump(result, f, indent=1)
    for kind, d in result["sets"].items():
        print(f"\n== {kind}: {d['ip_days']} IP-days, {d['attack_ip_days']} with an attack")
        print(pd.DataFrame(d["overall"]).T.to_string())
        print(pd.DataFrame(d["attacks_caught"]).T.to_string())
        if d["benign_flagged"]:
            print(pd.DataFrame(d["benign_flagged"]).T.to_string())
    print(); print(pd.DataFrame(result["bottleneck"]).to_string(index=False))


if __name__ == "__main__":
    main()
