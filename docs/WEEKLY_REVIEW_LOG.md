# Weekly Review Log

Running QA log for the Cybersecurity Log Analysis Assistant. Each 10-week batch is appended below as its own section and committed on its own.

---

## Batch 1 - Pipeline & Offline Agent QA Run, Seeds 1-10

**Date:** 2026-12-16  **Branch:** `qa/testing-and-docs`

### Scope and method (read this first)

This batch is **not a click-through of the live Streamlit UI**. The live app at https://cyber-log-ui.onrender.com/ never rendered in the cloud browser (see issue UI-1), so the weeks were run on the same code the UI calls:

- The app's own FastAPI backend (`api.py`) was driven in-process with the same requests the UI sends: `POST /analyze/demo`, then `POST /analyses/{id}/incidents/{id}/investigate` for **every** incident.
- Settings match the UI defaults: demo week = "With disguised attacks" (`dataset: hard`), detector `hybrid`, neural network alert level 1.0, brute force 10, credential stuffing 6, probing 15.
- Agents ran in `offline` mode (no LLM keys were set; `/health` reported no LLM providers).
- Environment: Linux sandbox, Python 3.13 with only `requirements.txt` installed (no PyTorch, no scikit-learn), the same setup as the GitHub Actions workflow. The saved model runs in NumPy.
- Ground truth comes from the synthetic generator (planted attacks and deliberately benign look-alikes). Precision and recall use the app's own evaluation block.
- Timings are in-process on a sandbox machine. They do **not** include Render, the network, Streamlit rendering or a cold start.

**Not covered in this batch:** the Incidents / Alerts / Charts tabs as drawn by Streamlit, UI responsiveness, LLM-written reports, and the human approval buttons. The numbers behind the tabs (alerts, incidents, failed logins per hour, top failing addresses) were produced and checked; how they look on screen was not.

### Weekly results

"Logs / Alerts / Incidents" are the figures the UI shows after **Analyse logs**. The severity split of the incidents is Critical / High / Medium / Low. The key incident was investigated first; in every week it was `INC-001`, Critical, "Account takeover after password attack". Every other incident was investigated too, so the verdict counts cover the whole week.

| Week / Seed | Detector | Logs / Alerts / Incidents (C/H/M/L) | Agent verdict & Verifier status | Observations |
|---|---|---|---|---|
| 1 | hybrid | 4,912 / 24 / 22 (1/6/12/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 22 verified. Verdicts: 10 attack, 9 suspicious, 3 benign. | All 14 planted attacks found. 8 false-alarm incidents. Event level: 392 TP, 68 FP, 1 FN. Largest incident list of the batch (22). |
| 2 | hybrid | 5,002 / 23 / 20 (1/7/9/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found, no missed events (0 FN). 6 false-alarm incidents. Most logs of the batch. |
| 3 | hybrid | 4,574 / 23 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. 7 false-alarm incidents. Lowest event precision (0.807). A normal download of 49.3 MB by `karan` raised a High exfiltration alert. |
| 4 | hybrid | 4,680 / 24 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. 7 false-alarm incidents. 3 large-transfer alerts (weeks 5 and 6 also had 3; the other weeks had 2). |
| 5 | hybrid | 4,724 / 24 / 20 (1/7/9/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found. 6 false-alarm incidents. INC-001 took 9 trace steps and 5 evidence items (other weeks: 8 and 4). |
| 6 | hybrid | 4,901 / 25 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. 7 false-alarm incidents. 9 neural-network alerts (joint highest). |
| 7 | hybrid | 4,718 / 22 / 20 (1/6/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found. 6 false-alarm incidents. Fewest alerts of the batch (22). |
| 8 | hybrid | 4,748 / 23 / 20 (1/7/9/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | **One planted attack missed:** EVA-05 (insider trickle download, 12 events, none flagged). 13/14 found, event recall 0.946, 21 FN. 7 false-alarm incidents. |
| 9 | hybrid | 4,686 / 25 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. Best event precision (0.897, 46 FP). 7 false-alarm incidents. |
| 10 | hybrid | 4,993 / 23 / 21 (1/6/11/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 7 / **4**. | 14/14 found. 7 false-alarm incidents. The only week where a neural-network false alarm was called likely_benign (4 benign verdicts instead of 3). |

Across all ten weeks: 207 incidents investigated, 207 verified, 0 first drafts rejected, 0 LLM fall-backs (all `offline` by design), no errors or HTTP failures. Analysing a week took 0.18-0.27 s. Investigating all of a week's incidents took 0.23-0.33 s.

### Accuracy against ground truth

| Week / Seed | Planted attacks found | Event TP / FP / FN | Event precision | Event recall | Alert precision | Incident precision (real / total) |
|---|---|---|---|---|---|---|
| 1 | 14 / 14 | 392 / 68 / 1 | 0.852 | 0.998 | 0.667 | 0.636 (14 / 22) |
| 2 | 14 / 14 | 350 / 73 / 0 | 0.827 | 1.000 | 0.739 | 0.700 (14 / 20) |
| 3 | 14 / 14 | 346 / 83 / 6 | 0.807 | 0.983 | 0.652 | 0.667 (14 / 21) |
| 4 | 14 / 14 | 364 / 83 / 1 | 0.814 | 0.997 | 0.667 | 0.667 (14 / 21) |
| 5 | 14 / 14 | 379 / 88 / 6 | 0.812 | 0.984 | 0.708 | 0.700 (14 / 20) |
| 6 | 14 / 14 | 355 / 73 / 1 | 0.829 | 0.997 | 0.680 | 0.667 (14 / 21) |
| 7 | 14 / 14 | 379 / 79 / 6 | 0.828 | 0.984 | 0.727 | 0.700 (14 / 20) |
| 8 | **13 / 14** | 364 / 77 / 21 | 0.825 | 0.946 | 0.652 | 0.650 (13 / 20) |
| 9 | 14 / 14 | 402 / 46 / 9 | 0.897 | 0.978 | 0.720 | 0.667 (14 / 21) |
| 10 | 14 / 14 | 387 / 67 / 1 | 0.852 | 0.997 | 0.696 | 0.667 (14 / 21) |
| **Batch** | **139 / 140** | mean precision 0.834 | | mean recall 0.987 | | 0.671 (139 / 207) |

### Agent verdicts against ground truth (all 207 incidents)

| Verdict | Incident touches a planted attack | Incident is a false alarm |
|---|---|---|
| likely_attack | 100 | **0** |
| suspicious | 39 | 37 |
| likely_benign | **0** | 31 |

Which attacks each detector caught (10 weeks each):

- **Rules only:** ATK-01 to ATK-06, ATK-08 and ATK-09 (all 10/10). ATK-07 (large download) was caught by its rule every week and also by the neural network in 3 weeks.
- **Neural network only:** the five disguised attacks EVA-01 to EVA-05 (the rules never fire on them). EVA-01 to EVA-04 were caught 10/10; EVA-05 was caught 9/10 (missed in week 8).

### Batch Summary

- **The results are stable.** Logs per week stay within 4,574-5,002, alerts within 22-25 and incidents within 20-22. Every week had exactly one Critical incident and three Low incidents. Event recall averaged 0.987 and event precision 0.834.
- **One planted attack out of 140 was missed:** EVA-05 in week 8. It is the slowest, quietest disguised attack (download-only, 12 events), and it is caught only by the neural network in the other nine weeks, so it is the least safe margin in the system.
- **False alarms are consistent, not random.** 68 of 207 incidents (33%) were false alarms. They fall into four repeating groups: 30 Low off-hours admin logins (three every week), 23 neural-network incidents, 10 High impossible-travel alerts (one every week, always the same user) and 5 large-download alerts from legitimate downloads.
- **The agents never raised a false `likely_attack`.** All 100 `likely_attack` verdicts were real attacks, and all 31 `likely_benign` verdicts were genuine false alarms. The weakness is the middle: `suspicious` was used for 76 incidents, and 37 of them (49%) were false alarms, so the label alone does not separate real from not real.
- **Verifier behaviour was clean.** All 207 reports passed 8/8 checks on the first draft. That is expected in offline mode, because the offline writer is built from verified facts. It says nothing yet about how often an LLM-written draft is rejected.
- **Speed is not a concern for the backend code** (under 0.3 s per analysis). Any slowness a user sees on the live site will come from hosting and the UI, not from this code.

### Revisions / Issues Logged

| ID | Severity | Finding | Evidence | Suggested follow-up |
|---|---|---|---|---|
| UI-1 | **High (blocks live QA)** | The live Streamlit app never renders in the cloud browser. The page stays on the grey loading skeleton, so the sidebar, **Analyse logs** and all tabs never appear. | This session: 2 page loads and about 2 minutes of waiting, plus one reload. An earlier session: 5 loads over about 5-6 minutes. In the earlier session `/_stcore/health` answered `ok`, so the server is up. Not caused by the data or the analysis code. | Open the site in a normal desktop browser and check whether it renders there. If it does not, check the Render logs for the UI service, confirm the UI can reach the API URL it is configured with, and check that WebSocket connections (`/_stcore/stream`) are allowed. This session's browser is likely blocking WebSockets, but that is a guess and was not confirmed. If only the cloud browser fails, record it as an environment limit. |
| Q-1 | Medium | The same High impossible-travel false alarm appears in all 10 weeks: `simran` logs in from IN (198.51.100.13) and 20 minutes later from NL (192.0.2.200). The agents call it `suspicious`, never an attack. | Alert present in every week checked (seeds 1-3 inspected in detail; 10 false-alarm travel incidents over the batch). | Allow-list known VPN or corporate egress addresses, or lower the severity when only one login of the pair comes from a new country. |
| Q-2 | Medium | Attack EVA-05 (insider trickle download) was missed completely in week 8: 0 of 12 events flagged. | Week 8: 13/14 scenarios, event recall 0.946. In the other 9 weeks only the neural network catches it. | Add a rule or feature for steady low-volume downloads by one account over many hours, so it no longer rests on one model. |
| Q-3 | Medium | `suspicious` is too broad. It covers 39 real incidents (off-hours admin attack, exfiltration, impossible travel, some neural-network findings) and 37 false alarms. | Verdict table above. | Have the agents give a short reason code or confidence so the analyst can tell the two apart (for example "known address", "download size vs typical"). |
| Q-4 | Low | Three Low "Off-hours privileged login" incidents appear every week and are all false alarms, correctly labelled `likely_benign`. They make up about 14% of the incident list. | 30 incidents over 10 weeks, all `likely_benign`. | Collapse Low `likely_benign` incidents into one group in the UI, or add a toggle to hide them. |
| Q-5 | Low | Large legitimate downloads trigger High exfiltration alerts. The agents call them `suspicious`. Example (week 3): a 49.3 MB download by `karan` against a typical 488 KB. | 5 High exfiltration false alarms over 10 weeks (weeks 3, 4, 5, 6 and 8). Each one contains events from the generator's deliberate "big legitimate download" case. | Compare with the account's own history over a longer period before using High severity. |
| Q-6 | Low | The neural network produced 23 false-alarm incidents, 22 called `suspicious` and 1 called `likely_benign` (week 10). Some contain events from the deliberate "busy day" and "big legitimate download" cases. | Cross-check against the generator's benign labels: big_legit_download 10, busy_day 6, broken_links 2, forgotten_password 1 (counted per benign case, so one incident can count more than once). 49 of the 68 false alarms come from ordinary traffic with no look-alike. | Raise the network alert level slightly or add a rule-based sanity check before alerting. This needs a precision/recall trade-off test, not a guess. |
| M-1 | Info | Not tested: Streamlit tab rendering, Charts, UI response time, the approval buttons, LLM-written reports, and Render cold-start behaviour. | See scope. | Repeat this batch in a working browser, and run a small batch with a free LLM key to measure the Verifier rejection rate. |

### Future Scope

1. **Fix and monitor the live UI first.** Add a Render health check that loads the real page (not only `/_stcore/health`), and a short "if this page does not load" message on the host.
2. **Extend this log to the UI.** Once the site loads, repeat seeds 1-10 by clicking through the tabs. Time **Analyse logs** and **Investigate with agents** on the live site, and note any layout or wording problems.
3. **Measure the LLM path.** Run the same ten weeks with a free provider and record the Verifier rejection rate, the retry rate and how often it falls back to offline.
4. **Close the EVA-05 gap** with a low-and-slow download rule, then re-run week 8.
5. **Reduce analyst noise**: group Low `likely_benign` incidents, add an allow-list for known VPN and egress addresses, and give `suspicious` verdicts a reason code.
6. **Widen the test weeks.** Seeds 1-10 are only a small sample. Batches 2 onward (weeks 11-20 and so on) will show whether the miss in week 8 is a one-off or a rate of about 1 in 10 weeks.
7. **Keep an eye on the cross-platform test failure** recorded for Week 4 (`test_time_limit` on Windows), so the final report covers both live and local QA.
