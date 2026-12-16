# Technical Report: Cybersecurity Log Analysis Assistant

Mahir Verma (MCO23379), Vanshika (CO23368) | Neural Networks and Deep Learning Lab | [Date]

## 1. Problem

Every website and server writes a log line for each login, page request and download. A small organisation collects thousands of lines a
week, and nobody has time to read them, so attacks are often noticed late. Our user is the IT person in such an organisation.
The system must (1) find suspicious behaviour, including attacks nobody wrote a rule for, (2) explain it in plain language with evidence,
and (3) propose safe next steps without ever acting alone.

## 2. Design

| Choice | Reason |
|---|---|
| Rules **and** a neural network | Rules are exact on known attacks but easy to avoid. The network needs no attack examples, so it can notice new ones |
| Autoencoder, not a classifier | A classifier needs many labelled attacks, which are rare in practice. An autoencoder learns from normal data only |
| Four agents with separate jobs | Each step can be tested, limited and logged alone |
| Verifier written as code | An LLM that checks an LLM can repeat the same mistake. Code compares every name, number and time with the evidence |
| Human approval | Blocking an address or resetting a password can harm an innocent user |
| NumPy on the server | PyTorch is too heavy for a 512 MB free server. Backend and page each used under 200 MB in our test |

The architecture diagram is in the README.

## 3. Neural network

**Input.** For each address and day we count ten things: events, failed logins, successful logins, share of failures, accounts tried, 404
responses, different pages, downloads, total MB and largest download. Addresses and names are not given to the network.

**Method.** The network squeezes the 10 numbers into 3 and rebuilds them. It was trained only on normal days, so it rebuilds normal days well
and strange days badly. The mean squared difference is the anomaly score. The alert level is the 99th percentile on separate normal days.

**Training.** 461 parameters, Adam (learning rate 0.001, batch 64), up to 400 epochs with early stopping, 2,929 training and 1,451
validation rows, about 20 seconds on a CPU. Final losses: 0.042 training, 0.041 validation, so there is no sign of overfitting.

**Size of the middle layer.** Size 3 was fixed after a small early trial, not chosen from this table.

| Middle layer | Validation loss | F1 standard | F1 disguised |
|---|---|---|---|
| 1 | 0.331 | 0.937 | 0.763 |
| **3** | 0.041 | 0.939 | 0.794 |
| 6 | 0.002 | 0.932 | 0.752 |

Size 6 has the lowest loss but not the best detection: with a wide middle, the network can also copy strange days.

## 4. Agents

| Agent | Goal | Input | Tools | Output |
|---|---|---|---|---|
| Triage | Urgency and open questions | Incident facts | none | Priority P1-P4, questions |
| Investigator | Collect evidence | Facts, questions, earlier results | Six read-only log tools | Tool results |
| Report Writer | Explain and propose | Facts, evidence | none | Verdict, summary, actions |
| Verifier | Reject unsupported claims | Report, evidence | Seven code checks | Pass or fail with reason |

Limits: 5 tool steps, 90 seconds, one retry, and a fixed list of 9 possible actions. Unknown tools, addresses and accounts are
refused. If the LLM fails or is not set up, the same workflow continues with written decision rules, and the page says so.

## 5. Evaluation

Training, validation and test weeks come from different random seeds. Full tables are in the README; the main results are:

- **Disguised attacks:** rules caught 3 of 100, Isolation Forest 80, autoencoder 100.
- **Standard attacks:** rules caught 180 of 180, the autoencoder 140. It misses night logins and impossible travel.
- **Both together** caught everything, with false alarms on 4.6% and 6.7% of normal address-days.
- **Agents (offline):** 200 of 200 reports verified, 555 of 555 tool calls valid, no attack called harmless.

**Error analysis.** The network's false alarms come mostly from large legitimate downloads (20 of 20) and very busy days (11 of 20). Both are
truly unusual, so the app marks them "suspicious" and suggests asking the account owner instead of blocking.

## 6. Safety

Only synthetic data and reserved addresses; no network contact with analysed addresses; keys only in environment variables; log text cleaned
because attackers control it; actions recorded but never executed. This is an educational tool, not a replacement for a security team.

## 7. Limitations and future work

See the README for the full list. Next steps: test on a public dataset, retrain per organisation, look at several days together
(for example with an LSTM), and measure the LLM mode with a real key.

## 8. Contributions and AI use

[Fill in honestly. State that an AI coding assistant wrote the code and documents, and what each member ran, changed, tested and checked.]
