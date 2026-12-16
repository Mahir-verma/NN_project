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

---

## Batch 2 - Pipeline & Offline Agent QA Run, Seeds 11-20

**Date:** 2026-12-16  **Branch:** `qa/testing-and-docs`

Method, settings and limits are the same as Batch 1 (app's own FastAPI backend driven in-process, dataset `hard`, detector `hybrid`, alert level 1.0, offline agents, CI-like Python 3.13 environment without PyTorch). This is not a click-through of the live UI. Every incident was investigated, and ground truth comes from the synthetic generator. Timings are backend-only.

**Live UI re-check:** at the start of this batch the live page was loaded once more in the cloud browser. It was still on the grey loading skeleton after more than a minute, with no sidebar and no **Analyse logs** button. Issue UI-1 therefore stays open.

### Weekly results

The key incident was `INC-001`, Critical, "Account takeover after password attack", in every week. Every other incident was investigated too.

| Week / Seed | Detector | Logs / Alerts / Incidents (C/H/M/L) | Agent verdict & Verifier status | Observations |
|---|---|---|---|---|
| 11 | hybrid | 4,955 / 22 / 19 (1/7/8/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 19 verified. Verdicts: 10 attack, 6 suspicious, 3 benign. | 14/14 found, no missed events (0 FN). Event precision 0.873, the best of the batch. 5 false-alarm incidents, the fewest of the batch. INC-001 took 9 trace steps and 5 evidence items. |
| 12 | hybrid | 4,641 / 24 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. 7 false-alarm incidents. 3 large-transfer alerts, one of them a legitimate download. |
| 13 | hybrid | 4,943 / 23 / 20 (1/7/9/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found. 6 false-alarm incidents. A "busy day" was flagged by the neural network as Medium. |
| 14 | hybrid | 4,672 / 25 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. 7 false-alarm incidents. 9 neural-network alerts. |
| 15 | hybrid | 4,769 / 27 / 22 (1/7/11/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 22 verified. Verdicts: 10 / 8 / **4**. | 14/14 found. Most alerts of the batch (27) and 10 neural-network alerts. 8 false-alarm incidents. One neural-network false alarm was called likely_benign (the 4th benign verdict). A "broken links" case produced one 10-event incident. INC-001 took 9 steps and 5 evidence items. |
| 16 | hybrid | 4,906 / 23 / 20 (1/7/9/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found. 6 false-alarm incidents. Lowest event recall of the batch (0.978, 8 FN) even though every attack was detected. |
| 17 | hybrid | 4,816 / 22 / 20 (1/6/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found. 6 false-alarm incidents. A "busy day" became one 15-event Medium incident. Event recall 0.984 (6 FN). |
| 18 | hybrid | 4,910 / 24 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found, 0 FN. 7 false-alarm incidents. |
| 19 | hybrid | 4,786 / 23 / 20 (1/7/9/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found. 6 false-alarm incidents. Lowest event precision of the batch (0.797, 91 FP). A "busy day" became a 13-event Medium incident. |
| 20 | hybrid | 4,528 / 25 / 23 (1/6/13/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 23 verified. Verdicts: 10 / **10** / 3. | 14/14 found. **Worst week for noise:** 9 false-alarm incidents (6 from the neural network, 3 of them from ordinary traffic), incident precision 0.609, 13 Medium incidents. Fewest logs of the batch but the most incidents. |

Across all ten weeks: 207 incidents investigated, 207 verified, 0 first drafts rejected, 0 LLM fall-backs (all `offline` by design), no errors or HTTP failures. Analysing a week took 0.19-0.23 s. Investigating all of a week's incidents took 0.24-0.32 s.

### Accuracy against ground truth

| Week / Seed | Planted attacks found | Event TP / FP / FN | Event precision | Event recall | Alert precision | Incident precision (real / total) |
|---|---|---|---|---|---|---|
| 11 | 14 / 14 | 393 / 57 / 0 | 0.873 | 1.000 | 0.773 | 0.737 (14 / 19) |
| 12 | 14 / 14 | 377 / 82 / 1 | 0.821 | 0.997 | 0.667 | 0.667 (14 / 21) |
| 13 | 14 / 14 | 357 / 79 / 1 | 0.819 | 0.997 | 0.696 | 0.700 (14 / 20) |
| 14 | 14 / 14 | 368 / 83 / 1 | 0.816 | 0.997 | 0.680 | 0.667 (14 / 21) |
| 15 | 14 / 14 | 393 / 81 / 1 | 0.829 | 0.998 | 0.667 | 0.636 (14 / 22) |
| 16 | 14 / 14 | 349 / 73 / 8 | 0.827 | 0.978 | 0.696 | 0.700 (14 / 20) |
| 17 | 14 / 14 | 361 / 88 / 6 | 0.804 | 0.984 | 0.727 | 0.700 (14 / 20) |
| 18 | 14 / 14 | 385 / 87 / 0 | 0.816 | 1.000 | 0.708 | 0.667 (14 / 21) |
| 19 | 14 / 14 | 357 / 91 / 1 | 0.797 | 0.997 | 0.696 | 0.700 (14 / 20) |
| 20 | 14 / 14 | 391 / 82 / 1 | 0.827 | 0.997 | 0.640 | 0.609 (14 / 23) |
| **Batch** | **140 / 140** | mean precision 0.823 | | mean recall 0.995 | | 0.676 (140 / 207) |

### Agent verdicts against ground truth (all 207 incidents)

| Verdict | Incident touches a planted attack | Incident is a false alarm |
|---|---|---|
| likely_attack | 100 | **0** |
| suspicious | 40 | 36 |
| likely_benign | **0** | 31 |

Which attacks each detector caught (10 weeks each): the rules caught ATK-01 to ATK-09 in every week (ATK-07 was also caught by the neural network in 2 weeks). The neural network alone caught the five disguised attacks EVA-01 to EVA-05 in every week, including **EVA-05 in 10/10 weeks** (it was missed in week 8 of Batch 1).

### Batch Summary

- **Detection was complete.** All 140 planted attacks were found. Event recall averaged 0.995 (Batch 1: 0.987) and event precision 0.823 (Batch 1: 0.834).
- **Volume stayed in the same band as Batch 1.** Logs 4,528-4,955, alerts 22-27, incidents 19-23. Every week again had one Critical and three Low incidents. Week 15 (27 alerts) and week 20 (23 incidents) are the highest values seen in either batch.
- **False alarms were again 67 of 207 incidents (32%)** and came from the same four groups: 30 Low off-hours admin logins (3 every week), 21 neural-network incidents, 10 High impossible-travel alerts (the same `simran` IN to NL login pair, 20 minutes apart, every week) and 6 High large-download alerts. All 6 large-download false alarms contain events from the generator's "big legitimate download" case (weeks 12, 13, 14, 15, 16 and 19).
- **The neural-network false alarms are mostly look-alike cases.** 14 of the 21 contain events from a deliberate look-alike (busy day 8, big legitimate download 4, broken links 2). The other 7 come from ordinary traffic. Week 20 alone had 6 neural-network false alarms.
- **The agents again never raised a false `likely_attack`.** All 100 `likely_attack` verdicts were real attacks and all 31 `likely_benign` verdicts were genuine false alarms. `suspicious` was used for 76 incidents and 36 of them (47%) were false alarms.
- **Verifier behaviour was identical to Batch 1.** 207 of 207 reports passed 8/8 checks on the first draft, with no retries. This is expected in offline mode.
- **Backend speed is not a concern** (under 0.35 s per week including all investigations).

### Revisions / Issues Logged

| ID | Severity | Finding | Evidence | Suggested follow-up |
|---|---|---|---|---|
| UI-1 | **High (blocks live QA)** | Still open. The live Streamlit page stays on the loading skeleton and never shows the sidebar or **Analyse logs**. | Re-checked at the start of this batch: one more load, still the skeleton after more than a minute. Earlier checks (Batch 1): 7 loads in two sessions. The server health check answered `ok` in the earlier session. | Same as Batch 1: check the page in a normal desktop browser, then the Render logs for the UI service, the API URL the UI is configured with, and WebSocket access. |
| Q-1 | Medium | Still present. The same High impossible-travel false alarm (`simran`, IN to NL in 20 minutes) appeared in all 10 weeks again. 20 of 20 weeks over both batches. | 10 false-alarm travel incidents this batch, all `suspicious`. | Allow-list known VPN or corporate egress addresses, or lower the severity when only one login of the pair comes from a new country. |
| Q-2 | Resolved as a one-off so far | The missed attack in week 8 (EVA-05) did not repeat. It was caught in all 10 weeks here. | EVA-05 detected 10/10 by the neural network. Over 20 weeks the miss rate is 1 in 20. | Keep watching in later batches. A low-and-slow download rule would still make this attack independent of one model. |
| Q-3 | Medium | `suspicious` is still too broad: 40 real incidents and 36 false alarms received it (76 total, 47% false alarms). | Verdict table above. | Give `suspicious` verdicts a reason code or confidence so the analyst can tell the two groups apart. |
| Q-4 | Low | Three Low "Off-hours privileged login" false alarms per week (30 this batch), all `likely_benign`. About 14% of the incident list. | 30 incidents over 10 weeks. | Collapse Low `likely_benign` incidents into one group or add a hide toggle in the UI. |
| Q-5 | Low | Legitimate large downloads trigger High exfiltration alerts, all called `suspicious`. 6 this batch (weeks 12, 13, 14, 15, 16, 19). 11 over 20 weeks. | Each of the 6 contains events from the "big legitimate download" case. | Compare with the account's own history over a longer period before using High severity. |
| Q-6 | Low | Neural-network false alarms: 21 this batch (20 `suspicious`, 1 `likely_benign` in week 15). 14 are deliberate look-alike cases and 7 are ordinary traffic. | See summary. | Raise the network alert level slightly or add a rule-based sanity check. This needs a precision/recall trade-off test, not a guess. |
| Q-7 | Low | Week 20 had a burst of noise: 9 false-alarm incidents, incident precision 0.609 (lowest of all 20 weeks), 13 Medium incidents. 6 of the false alarms came from the neural network and 3 of those from ordinary traffic. | Week 20 row above. | Look at what was different about seed 20's normal traffic (for example a higher share of unusual but harmless days). If the network flags more unusual days on some weeks, an adaptive threshold or a per-week review may be needed. |
| M-1 | Info | Not tested: Streamlit tab rendering, Charts, UI response time, the approval buttons, LLM-written reports, Render cold-start behaviour. | See scope. | Repeat in a working browser, and run a small batch with a free LLM key to measure the Verifier rejection rate. |

### Running totals, Batches 1-2 (weeks 1-20)

| Measure | Batch 1 (1-10) | Batch 2 (11-20) | Total (1-20) |
|---|---|---|---|
| Logs analysed | 47,938 | 47,926 | 95,864 |
| Alerts | 236 | 238 | 474 |
| Incidents | 207 | 207 | 414 |
| Planted attacks found | 139 / 140 | 140 / 140 | 279 / 280 (99.6%) |
| False-alarm incidents | 68 | 67 | 135 (33%) |
| False `likely_attack` verdicts | 0 | 0 | 0 of 200 |
| Real attacks called `likely_benign` | 0 | 0 | 0 of 279 |
| `suspicious` that were false alarms | 37 of 76 | 36 of 76 | 73 of 152 (48%) |
| Reports passing the Verifier first time | 207 / 207 | 207 / 207 | 414 / 414 |
| Mean event precision / recall | 0.834 / 0.987 | 0.823 / 0.995 | 0.829 / 0.991 |

Note: "real attacks called `likely_benign`" counts the 279 incidents that touch a planted attack across both batches (139 + 140).

### Future Scope

1. **Get the live UI loading**, then repeat these 20 seeds with a real click-through and a stopwatch on **Analyse logs** and **Investigate with agents**.
2. **Reduce the repeating noise.** Three off-hours Low incidents and one VPN-style travel alert appear in every single week. Grouping them, or allowing known addresses, would remove about a third of the false alarms.
3. **Teach the neural network the look-alikes.** Most of its false alarms (14 of 21 this batch) are busy days, big legitimate downloads and broken-link days. Adding such days to the normal training data, then re-checking the miss rate on the disguised attacks, is the most direct fix.
4. **Make `suspicious` more useful.** A reason code or confidence per verdict would separate the 40 real incidents from the 36 false alarms that currently share the label.
5. **Measure the LLM path** with a free provider: Verifier rejection rate, retry rate and fall-back rate.
6. **Keep sampling weeks.** The week 8 miss did not repeat in weeks 11-20, but 1 in 20 weeks is still too few weeks to be sure of the true miss rate. Batch 3 (weeks 21-30) will add ten more.
7. **Keep an eye on the cross-platform test failure** recorded for Week 4 (`test_time_limit` on Windows).

---

## Batch 3 - Pipeline & Offline Agent QA Run, Seeds 21-30

**Date:** 2026-12-16  **Branch:** `qa/testing-and-docs`

Method, settings and limits are the same as Batches 1 and 2 (app's own FastAPI backend driven in-process, dataset `hard`, detector `hybrid`, alert level 1.0, offline agents, CI-like Python 3.13 environment without PyTorch). This is not a click-through of the live UI. Every incident was investigated, and ground truth comes from the synthetic generator. Timings are backend-only.

**Live UI re-check:** at the start of this batch the live page was loaded once more in the cloud browser. It was still on the grey loading skeleton more than a minute later, with no sidebar and no **Analyse logs** button. Issue UI-1 stays open.

### Weekly results

The key incident was `INC-001`, Critical, "Account takeover after password attack", in every week. Every other incident was investigated too.

| Week / Seed | Detector | Logs / Alerts / Incidents (C/H/M/L) | Agent verdict & Verifier status | Observations |
|---|---|---|---|---|
| 21 | hybrid | 5,051 / 25 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 attack, 8 suspicious, 3 benign. | 14/14 found. 7 false-alarm incidents. Analysis took 0.37 s, the slowest of the batch (first request of the run, so it probably includes warm-up). INC-001 took 9 trace steps and 5 evidence items. |
| 22 | hybrid | 4,977 / 21 / 19 (1/7/8/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 19 verified. Verdicts: 10 / 6 / 3. | 14/14 found, no missed events (0 FN). 5 false-alarm incidents, the fewest of the batch. Event precision 0.853. |
| 23 | hybrid | 4,928 / 21 / 19 (1/6/9/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 19 verified. Verdicts: 10 / 6 / 3. | 14/14 found. 5 false-alarm incidents. Best event precision of the batch (0.876, only 50 FP) but 9 events missed (recall 0.975). |
| 24 | hybrid | 5,146 / 23 / 20 (1/6/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: 10 / 7 / 3. | 14/14 found. 6 false-alarm incidents. Most logs of the batch (5,146). 9 events missed (recall 0.975). |
| 25 | hybrid | 4,860 / 29 / 24 (1/8/12/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 24 verified. Verdicts: 10 / **11** / 3. | 14/14 found. **Noisiest week of all 30 seen so far:** 10 false-alarm incidents (5 from the neural network), incident precision 0.583, 29 alerts (12 from the neural network), 4 impossible-travel alerts. The usual `simran` IN to NL false alarm was 9.2 min apart instead of the usual 20. Investigating all incidents took 0.44 s, the slowest of the batch. |
| 26 | hybrid | 4,754 / 22 / 21 (1/7/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. 7 false-alarm incidents. The neural network flagged both a "busy day" (14 events) and a "broken links" day (7 events). |
| 27 | hybrid | 5,095 / 23 / 21 (1/6/11/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 21 verified. Verdicts: 10 / 8 / 3. | 14/14 found. 7 false-alarm incidents. A "busy day" became one 16-event Medium incident. Event recall 0.998 (1 FN). |
| 28 | hybrid | 4,660 / 22 / 20 (1/6/10/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 20 verified. Verdicts: **9** / 8 / 3. | Fewest logs of the batch. All 14 attacks found, but only 13 real incidents: two different attacks (EVA-02 slow credential stuffing and EVA-03 slow scan) came from one address and were grouped into a single 54-event neural-network incident (verdict likely_attack, P3, which is correct). That is why there are 9 `likely_attack` verdicts instead of 10. 7 false-alarm incidents. INC-001 took 9 steps and 5 evidence items. |
| 29 | hybrid | 4,806 / 26 / 22 (1/7/11/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 22 verified. Verdicts: 10 / 9 / 3. | 14/14 found. 8 false-alarm incidents, 10 neural-network alerts. Lowest event precision of the batch (0.795, 93 FP). Event recall 0.978 (8 FN). |
| 30 | hybrid | 4,775 / 27 / 23 (1/8/11/3) | INC-001 likely_attack, P1, 5 actions. Verifier 8/8. All 23 verified. Verdicts: 10 / 10 / 3. | 14/14 found, 0 FN. 9 false-alarm incidents, incident precision 0.609. A legitimate large download is listed as INC-002 (High), ahead of the real-looking but false travel alert (INC-003). 10 neural-network alerts. |

Across all ten weeks: 210 incidents investigated, 210 verified, 0 first drafts rejected, 0 LLM fall-backs (all `offline` by design), no errors or HTTP failures. Analysing a week took 0.18-0.37 s. Investigating all of a week's incidents took 0.25-0.44 s.

### Accuracy against ground truth

| Week / Seed | Planted attacks found | Event TP / FP / FN | Event precision | Event recall | Alert precision | Incident precision (real / total) |
|---|---|---|---|---|---|---|
| 21 | 14 / 14 | 345 / 79 / 6 | 0.814 | 0.983 | 0.680 | 0.667 (14 / 21) |
| 22 | 14 / 14 | 353 / 61 / 0 | 0.853 | 1.000 | 0.762 | 0.737 (14 / 19) |
| 23 | 14 / 14 | 352 / 50 / 9 | 0.876 | 0.975 | 0.762 | 0.737 (14 / 19) |
| 24 | 14 / 14 | 356 / 73 / 9 | 0.830 | 0.975 | 0.739 | 0.700 (14 / 20) |
| 25 | 14 / 14 | 405 / 91 / 6 | 0.817 | 0.985 | 0.621 | 0.583 (14 / 24) |
| 26 | 14 / 14 | 384 / 79 / 6 | 0.829 | 0.985 | 0.682 | 0.667 (14 / 21) |
| 27 | 14 / 14 | 410 / 85 / 1 | 0.828 | 0.998 | 0.696 | 0.667 (14 / 21) |
| 28 | 14 / 14 | 352 / 64 / 6 | 0.846 | 0.983 | 0.682 | 0.650 (13 / 20) |
| 29 | 14 / 14 | 361 / 93 / 8 | 0.795 | 0.978 | 0.692 | 0.636 (14 / 22) |
| 30 | 14 / 14 | 352 / 77 / 0 | 0.821 | 1.000 | 0.630 | 0.609 (14 / 23) |
| **Batch** | **140 / 140** | mean precision 0.831 | | mean recall 0.986 | | 0.662 (139 / 210) |

In week 28 the 13 real incidents cover all 14 attacks, because two attacks share one incident.

### Agent verdicts against ground truth (all 210 incidents)

| Verdict | Incident touches a planted attack | Incident is a false alarm |
|---|---|---|
| likely_attack | 99 | **0** |
| suspicious | 40 | 41 |
| likely_benign | **0** | 30 |

Which attacks each detector caught (10 weeks each): the rules caught ATK-01 to ATK-09 in every week (ATK-07 was also caught by the neural network in 4 weeks). The neural network alone caught the five disguised attacks EVA-01 to EVA-05 in every week, including EVA-05 in 10/10 weeks.

### Batch Summary

- **Detection was complete again.** All 140 planted attacks were found. Event precision averaged 0.831 and event recall 0.986 (Batch 2: 0.823 / 0.995; Batch 1: 0.834 / 0.987).
- **This batch was noisier at the top end.** Week 25 (29 alerts, 24 incidents) is the busiest of the first 30 weeks, and week 30 (27 alerts, 23 incidents) ties with week 15 on alerts and week 20 on incidents. Incident precision fell to 0.583 in week 25 (the lowest so far) and 0.609 in week 30. Weeks 20, 25 and 30 are now the three weeks with incident precision at or below 0.61.
- **False alarms were 71 of 210 incidents (34%)**, in the same four groups as before: 30 Low off-hours admin logins (3 every week), 27 neural-network incidents, 10 High impossible-travel alerts (`simran`, IN to NL, every week) and 4 High large-download alerts (weeks 21, 25, 26 and 30, each containing a "big legitimate download").
- **The neural-network false alarms are more evenly split this time.** 15 of the 27 contain events from a deliberate look-alike (big legitimate download 6, busy day 7, broken links 2) and 12 come from ordinary traffic (Batch 2: 7). Because the look-alike share dropped, "teach the network the look-alikes" alone will not remove most of these.
- **The agents again never raised a false `likely_attack`.** All 99 `likely_attack` verdicts were real attacks and all 30 `likely_benign` verdicts were genuine false alarms. `suspicious` was used for 81 incidents and 41 of them (51%) were false alarms, so for the first time more than half of the `suspicious` verdicts were wrong alarms.
- **Event recall was slightly lower in more weeks.** Seven of the ten weeks missed 6-9 events (recall 0.975-0.985) even though every attack was detected. This looks like the tail of long attacks not being flagged. It was not investigated further.
- **Verifier behaviour stayed identical:** 210 of 210 reports passed 8/8 checks on the first draft.
- **Backend speed is not a concern** (under 0.45 s per week including all investigations).

### Revisions / Issues Logged

| ID | Severity | Finding | Evidence | Suggested follow-up |
|---|---|---|---|---|
| UI-1 | **High (blocks live QA)** | Still open. The live Streamlit page stays on the loading skeleton and never shows the sidebar or **Analyse logs**. | Re-checked at the start of this batch: one more load, still the skeleton more than a minute later. 9 loads in total across the three batches. The health check answered `ok` when it was tested earlier. | Check the page in a normal desktop browser, then the Render logs for the UI service, the API URL the UI is configured with, and WebSocket access. |
| Q-1 | Medium | Still present: the High impossible-travel false alarm (`simran`, IN to NL) appeared in all 10 weeks again, so 30 of 30 weeks so far. In week 25 the gap was 9.2 minutes instead of the usual 20, so the pair is not byte-for-byte the same every week. | 10 false-alarm travel incidents this batch, all `suspicious`. | Allow-list known VPN or corporate egress addresses, or lower the severity when only one login of the pair comes from a new country. |
| Q-2 | Low | EVA-05 (insider trickle download) was caught 10/10 again. One miss in 30 weeks (week 8). | EVA-05 detected only by the neural network, 10 of 10. | Keep watching. A low-and-slow download rule would still make this attack independent of one model. |
| Q-3 | Medium | `suspicious` is now wrong more often than right: 41 of 81 uses (51%) this batch were false alarms. Over 30 weeks, 114 of 233 (49%). | Verdict table above. | Give `suspicious` verdicts a reason code or confidence so the analyst can tell the two groups apart. |
| Q-4 | Low | Three Low "Off-hours privileged login" false alarms every week (30 this batch), all `likely_benign`. About 14% of the incident list. | 30 incidents over 10 weeks. | Collapse Low `likely_benign` incidents into one group or add a hide toggle. |
| Q-5 | Low | Legitimate large downloads trigger High exfiltration alerts, all called `suspicious`. 4 this batch (weeks 21, 25, 26, 30). 15 over 30 weeks. | Each contains events from the "big legitimate download" case. | Compare with the account's own history over a longer period before using High severity. |
| Q-6 | Low | Neural-network false alarms: 27 this batch, all `suspicious`. 15 contain deliberate look-alike events and 12 are ordinary traffic. | See summary. | Raise the network alert level slightly or add a rule-based sanity check, and test the precision/recall trade-off before changing anything. |
| Q-7 | Medium | Noise spikes are recurring: weeks 20, 25 and 30 each had incident precision at or below 0.61. Week 25 is the worst (10 false alarms, precision 0.583, 29 alerts, 12 neural-network alerts). | Week 25 and 30 rows above, week 20 in Batch 2. | Look at what was different about those weeks' normal traffic. If the network flags more unusual days on some weeks, an adaptive threshold or a per-week review may be needed. |
| Q-8 | Low | Incident grouping can merge two different attacks into one incident. In week 28, EVA-02 and EVA-03 came from one address and became a single 54-event neural-network incident. The verdict was right (`likely_attack`, P3), but the report describes one story for two attacks, and the attack count by incident (13) is lower than by scenario (14). | Week 28, `INC-013`. | Consider splitting an incident when it contains clearly different behaviour types (many accounts versus many paths) or noting "multiple behaviours" in the report. |
| Q-9 | Low | Event recall slipped to 0.975-0.985 in 7 of the 10 weeks even though every attack was detected. 6-9 attack events were left unflagged in those weeks (weeks 21, 23, 24, 25, 26, 28, 29). | Accuracy table above. | Check which events are missed (for example the tail of long attacks) before deciding whether it matters. Not investigated in this batch. |
| M-1 | Info | Not tested: Streamlit tab rendering, Charts, UI response time, the approval buttons, LLM-written reports, Render cold-start behaviour. | See scope. | Repeat in a working browser, and run a small batch with a free LLM key to measure the Verifier rejection rate. |

### Running totals, Batches 1-3 (weeks 1-30)

| Measure | Batch 1 (1-10) | Batch 2 (11-20) | Batch 3 (21-30) | Total (1-30) |
|---|---|---|---|---|
| Logs analysed | 47,938 | 47,926 | 49,052 | 144,916 |
| Alerts | 236 | 238 | 239 | 713 |
| Incidents | 207 | 207 | 210 | 624 |
| Planted attacks found | 139 / 140 | 140 / 140 | 140 / 140 | 419 / 420 (99.8%) |
| False-alarm incidents | 68 | 67 | 71 | 206 (33%) |
| False `likely_attack` verdicts | 0 | 0 | 0 | 0 of 299 |
| Real attacks called `likely_benign` | 0 | 0 | 0 | 0 of 418 |
| `suspicious` that were false alarms | 37 of 76 | 36 of 76 | 41 of 81 | 114 of 233 (49%) |
| Reports passing the Verifier first time | 207 / 207 | 207 / 207 | 210 / 210 | 624 / 624 |
| Mean event precision / recall | 0.834 / 0.987 | 0.823 / 0.995 | 0.831 / 0.986 | 0.829 / 0.989 |

Note: "real attacks called `likely_benign`" counts the incidents that touch a planted attack (139 + 140 + 139 = 418). The planted attacks found row counts scenarios (140 per batch), so the two figures differ by one because of the week 28 merge.

### Future Scope

1. **Get the live UI loading**, then repeat these 30 seeds with a real click-through and a stopwatch on **Analyse logs** and **Investigate with agents**.
2. **Reduce the repeating noise.** Three off-hours Low incidents and one VPN-style travel alert appear in every single week. Grouping them, or allowing known addresses, would remove about a third of the false alarms.
3. **Look at the neural network's ordinary-traffic false alarms.** The look-alike cases explain only 15 of 27 this batch, so more look-alike training days would help but not solve it. The noisy weeks (20, 25, 30) are the best place to start.
4. **Make `suspicious` more useful.** It is now wrong about half the time. A reason code or confidence per verdict would separate real from false.
5. **Check incident grouping** for cases like week 28, where two attacks from one address were merged, and decide whether the report should say so.
6. **Look at the missing events** in weeks with recall below 0.985 to see whether anything important is left unflagged.
7. **Measure the LLM path** with a free provider: Verifier rejection rate, retry rate and fall-back rate.
8. **Keep an eye on the cross-platform test failure** recorded for Week 4 (`test_time_limit` on Windows).
