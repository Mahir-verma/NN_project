"""Command-line entry point.

    python main.py                          # generate synthetic logs, analyse, write outputs/
    python main.py --logs my.csv            # analyse your own log file (ground truth optional)
    python main.py --detector rules         # rules only (default: rules + neural network)
    python main.py --agents                 # also run the agent workflow on every incident (offline)
    python main.py --agents --provider groq # agents on an LLM (needs GROQ_API_KEY); falls back safely
"""
import argparse
import json
import os

import pandas as pd

from rules.config import Config
from rules.detection import load_logs
from evaluation.evaluate import evaluate
from data_generation.generate_logs import generate
from rules.pipeline import DETECTORS, run_pipeline
from backend.report import render_report
from ai_agents.summarize import summarize_incident
from ai_agents import llm
from ai_agents.agents import investigate_incident, report_markdown


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--logs", help="CSV log file to analyse (default: generate synthetic logs)")
    ap.add_argument("--truth", help="ground_truth.csv for evaluation (auto-detected next to --logs)")
    ap.add_argument("--seed", type=int, default=42, help="seed for synthetic log generation")
    ap.add_argument("--out", default="outputs", help="output directory")
    ap.add_argument("--detector", default="hybrid", choices=DETECTORS)
    ap.add_argument("--agents", action="store_true", help="run the agent workflow on every incident")
    ap.add_argument("--provider", default="offline", choices=["offline", *llm.PROVIDERS])
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    truth = None
    if args.logs:
        raw = pd.read_csv(args.logs)
        guess = args.truth or os.path.join(os.path.dirname(args.logs), "ground_truth.csv")
        if os.path.exists(guess):
            truth = pd.read_csv(guess)
    else:
        raw, truth = generate(args.seed)
        os.makedirs("data", exist_ok=True)
        raw.to_csv("data/logs.csv", index=False)
        truth.to_csv("data/ground_truth.csv", index=False)

    cfg = Config()
    df = load_logs(raw)
    alerts, incidents = run_pipeline(df, cfg, args.detector)
    print(f"{len(df):,} events -> {len(alerts)} alerts -> {len(incidents)} incidents\n")
    print(f"{'ID':8}{'Severity':10}{'Alerts':7}Incident")
    for i in incidents:
        print(f"{i['incident_id']:8}{i['severity']:10}{len(i['alerts']):<7}{i['title']}")

    summaries = {}
    for i in incidents:
        if args.agents:
            r = investigate_incident(df, i, args.provider)
            summaries[i["incident_id"]] = {"text": report_markdown(r), "source": f"agents ({r['engine']})", "note": " ".join(r["notes"])}
        else:
            summaries[i["incident_id"]] = summarize_incident(i)

    eval_results = None
    if truth is not None:
        eval_results = [evaluate(df, alerts, incidents, truth, floor) for floor in ("Low", "Medium")]
        print("\nEvaluation (event level):")
        for r in eval_results:
            e, s = r["event_level"], r["scenario_level"]
            print(f"  alerts >= {r['min_severity']:6}: precision {e['precision']:.3f}  recall {e['recall']:.3f}  "
                  f"FP rate {e['false_positive_rate']:.4f}  | scenarios detected {s['detected']}/{s['planted']}")

    pd.DataFrame([a.to_dict() | {"details": json.dumps(a.details)} for a in alerts]).to_csv(f"{args.out}/alerts.csv", index=False)
    with open(f"{args.out}/incidents.json", "w") as f:
        json.dump([{k: v for k, v in i.items() if k != "event_ids"} for i in incidents], f, indent=2)
    if eval_results:
        with open(f"{args.out}/evaluation.json", "w") as f:
            json.dump(eval_results, f, indent=2)
    with open(f"{args.out}/report.md", "w") as f:
        f.write(render_report(incidents, summaries, eval_results, len(df), len(alerts)))
    print(f"\nWrote alerts.csv, incidents.json, report.md{', evaluation.json' if eval_results else ''} to {args.out}/")


if __name__ == "__main__":
    main()
