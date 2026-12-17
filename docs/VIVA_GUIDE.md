# Presentation and Viva Guide

## Words you need

| Word | Meaning |
|---|---|
| Log | A diary a server keeps: who did what, when and from which address |
| IP address | The "house address" of a computer on the internet |
| Brute force | Trying many passwords on one account |
| Credential stuffing | Trying leaked passwords on many accounts |
| 404 | "Page not found". Many of them mean someone is guessing hidden pages |
| Autoencoder | A neural network that learns to copy its input through a narrow middle |
| Reconstruction error | How badly the copy differs from the original. Large means unusual |
| Precision | Of everything we flagged, how much was really an attack |
| Recall | Of all real attacks, how many we found |
| F1 | One number that balances precision and recall |
| Agent | A program with a goal that decides its next step and uses tools |
| Prompt injection | Hiding instructions in data to trick an LLM |

## Live demo (4 minutes)

1. Wake the app a few minutes early. Show the start page.
2. Press **Analyse logs** (disguised attacks, both detectors). "Over 5,000 log lines became 23 incidents."
3. Open **INC-001** and press **Investigate with agents**. Show the verdict, then "How the agents worked".
4. Type your name and approve one action. "It is recorded, not executed."
5. Choose a yellow incident, "Unusual behaviour found by the neural network". "No rule caught this one."
6. Switch the detector to **Rules only** and analyse again. Those incidents disappear.
7. Open **How good is it?** and explain the first table.

## Likely questions

**Why a neural network if you have rules?** Rules only find what we described. When attackers slow down, our rules caught 3 of 100 and the network caught 100.

**Why an autoencoder?** Real attack examples are rare. It needs only normal data, and anything it cannot copy is unusual.

**Explain the layers.** 10 inputs, 16, 3, 16, 10 outputs. The middle 3 force it to learn the main pattern instead of memorising. ReLU between layers, none at the end because outputs can be negative.

**What is the loss function?** Mean squared error between input and copy, minimised with Adam and backpropagation.

**Why log(1+x) and standardisation?** Downloads can be 1 or 500 MB. Without scaling, the biggest feature would dominate.

**How was the alert level chosen?** The 99th percentile of the error on separate normal days, so about 1% of ordinary days are flagged.

**Is it overfitting?** Training loss 0.042 and validation loss 0.041 are almost equal. Training, validation and test use different weeks.

**100% sounds too good.** Correct to doubt it. The data is synthetic and the same team made the attacks. It also raised false alarms, and alone it missed two standard attack types. Real results would be lower.

**What does the network miss?** A night login from a new address and impossible travel. Their event *counts* look normal. The rules catch them, so we use both.

**Why is the hybrid's F1 lower?** It adds the false alarms of both. We accept that because missing an attack costs more than checking a false alarm.

**What makes these agents and not just functions?** The Investigator picks its next tool from what it has already found, within limits. In LLM mode, the model makes that choice. In offline mode, written rules do, and we say so openly.

**Which framework?** None. We wrote a small controlled workflow, which the guidelines allow ("equivalent orchestration"). It is easier to test and explain.

**How do you stop the LLM inventing things?** The Verifier compares every address, account, number and time with the evidence. One retry, then the offline report is used.

**Can it harm a real system?** No. It only reads logs. Actions are suggestions that a person approves, and even then nothing runs.

**Why FastAPI and Streamlit?** FastAPI gives tested endpoints and automatic documentation. Streamlit gives a usable page in Python. They run as two separate services.

**Did you use AI to build it?** Answer truthfully: yes, an AI coding assistant. Then explain what you ran, checked and changed.

## Who can own what

Split it however you like, but **both** must be able to explain everything, and only claim work you really did.

| Member 1: data and model | Member 2: agents and product |
|---|---|
| `features.py`, `train_autoencoder.py`, `compare_models.py` | `agents.py`, `tools.py`, `llm.py`, `api.py`, `app.py` |
| Retrain; try another middle size or learning rate; write down the result | Get an LLM key; run `python -m evaluation.evaluate_agents --provider groq --weeks 1 --incidents 6`; write down the result |
| Add one new disguised attack and its test | Deploy on Render; add one improvement to the page |

These are real pieces of work, so they also give each of you real commits.
