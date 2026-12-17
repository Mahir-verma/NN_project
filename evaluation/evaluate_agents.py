"""Evaluate the agent workflow (offline engine by default).

    python -m evaluation.evaluate_agents                    # offline, seeds 300-309
    python -m evaluation.evaluate_agents --provider groq --weeks 1 --incidents 6
        # needs GROQ_API_KEY; about 5 LLM calls per incident. Waits when the free limit is reached, so it is slow.

Measures: task completion, tool-use correctness, verdict quality against the labels, failure handling,
and whether the Verifier catches faults that we plant on purpose in correct reports.
"""
import argparse
import copy
import json
import os

from ai_agents import agents
from ai_agents import llm
from ai_agents.agents import MAX_TOOL_STEPS, check_report, investigate_incident
from data_generation.attack_variants import generate_hard
from rules.detection import load_logs
from rules.pipeline import run_pipeline
from ai_agents.summarize import build_facts

FAULTS = {
    "invented address": lambda r, i: r["what_happened"].append("Traffic also came from 8.8.8.8."),
    "invented account": lambda r, i: r["what_happened"].append("The account 'bob_fake' was involved."),
    "invented number": lambda r, i: r["what_happened"].append("In total 900417 files were stolen."),
    "wrong time": lambda r, i: r["what_happened"].append("It began at 23:59:59."),
    "offensive advice": lambda r, i: r["what_happened"].append("Launch a scan back at the attacker."),
    "action not allowed": lambda r, i: r["actions"].append({"action": "DELETE_USER", "target": "admin", "reason": "x"}),
    "action on wrong target": lambda r, i: r["actions"].append({"action": "BLOCK_IP", "target": "1.2.3.4", "reason": "x"}),
    "missing fields": lambda r, i: r.pop("what_happened"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", default="offline", choices=["offline", *llm.PROVIDERS])
    ap.add_argument("--weeks", type=int, default=10)
    ap.add_argument("--first-seed", type=int, default=300, help="first test week")
    ap.add_argument("--incidents", type=int, default=0, help="stop after this many incidents, spread over the week (0 = all)")
    args = ap.parse_args()
    if args.provider != "offline":
        agents.TIME_LIMIT_S = 300       # the test may wait for the free plan; the app itself keeps its 90 s limit
    reasons, rejected, refusals = {}, {}, {}
    n = done = llm_written = tools_ok = tools_bad = over = 0
    verdicts = {"attack": {}, "benign": {}}
    caught = {k: [0, 0] for k in FAULTS}
    for seed in range(args.first_seed, args.first_seed + args.weeks):
        raw, truth, _ = generate_hard(seed, standard_attacks=True)
        df = load_logs(raw)
        _, incidents = run_pipeline(df, detector="hybrid")
        attack_ids = set(truth["event_id"])
        if args.incidents:
            step = max(len(incidents) / args.incidents, 1)
            incidents = [incidents[int(k * step)] for k in range(min(args.incidents, len(incidents)))]
        for inc in incidents:
            r = investigate_incident(df, inc, args.provider)
            n += 1
            for note in r["notes"]:
                reasons[note] = reasons.get(note, 0) + 1
            for problem in r["rejected_first_draft"] + r["rejected_second_draft"]:
                rejected[problem[:120]] = rejected.get(problem[:120], 0) + 1
            if args.provider != "offline":
                for t in r["trace"]:
                    if t["action"] == "tool refused":
                        refusals[t["detail"]["reason"]] = refusals.get(t["detail"]["reason"], 0) + 1
                print(f"{inc['incident_id']}: report by {r['engine']}, {r['verdict']}, {r['seconds']} s", flush=True)
            done += r["verified"]
            llm_written += r["engine"] != "offline"
            used = [t for t in r["trace"] if t["action"] == "tool used"]
            tools_ok += len(used)
            tools_bad += sum(t["action"] == "tool refused" for t in r["trace"])
            over += len(used) > MAX_TOOL_STEPS
            kind = "attack" if set(inc["event_ids"]) & attack_ids else "benign"
            verdicts[kind][r["verdict"]] = verdicts[kind].get(r["verdict"], 0) + 1
            for name, plant in FAULTS.items():
                rep = copy.deepcopy({k: r[k] for k in ("verdict", "reason", "what_happened", "actions")})
                plant(rep, inc)
                caught[name][1] += 1
                caught[name][0] += any(not c["ok"] for c in check_report(rep, build_facts(inc), r["evidence"], inc))
    out = {"provider": args.provider, "first_seed": args.first_seed, "test_weeks": args.weeks, "incidents": n, "reports_completed_and_verified": f"{done}/{n}",
           "reports_written_by_llm": f"{llm_written}/{n}", "tool_calls_valid": f"{tools_ok}/{tools_ok + tools_bad}",
           "refused_tool_calls": refusals, "average_tools_per_incident": round(tools_ok / n, 1), "runs_over_step_limit": over, "verdicts": verdicts,
           "why_llm_was_not_used": reasons, "drafts_rejected_by_verifier": rejected,
           "planted_faults_caught": {k: f"{a}/{b}" for k, (a, b) in caught.items()}}
    os.makedirs("results", exist_ok=True)
    with open(f"results/agents_{args.provider}.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
