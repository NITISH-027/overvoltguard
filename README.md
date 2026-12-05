# ⚡ OverVolt Guard

**A security guard that sits between an AI agent and its tools: a small trained model and rules flag poisoned text, and a signed deny-by-default contract refuses any action nobody allowed, with evidence anyone can re-check.**

**Defence in depth.** Detectors fail, so the guard does not depend on one. (1) A trained text model and fixed rules look at outside text and can only tighten: refuse, or stop and ask the owner. (2) Even if both miss, an action with no clause in the signed contract, or aimed at an address that is not in the directory, is refused before it runs. (3) Every decision is a signed, chained record, and a separate verifier re-derives the result from exported files. The agent, and the model, may propose or flag. They never approve.

🏆 Team OverVolt, Clash of Commits 2026, VIT Chennai. Problem statement **PS-CYB-02**.

> 🧪 **Honest status:** reference harness, not a product. All evidence is tier H: same author, same machine, same kernel. It is not independent evidence. Items that did not run are marked `NOT RUN` in the register and are never counted as passed.

## 🎯 Problem and persona

- **Problem (PS-CYB-02):** a real-time security proxy that intercepts AI tool executions to stop prompt injection, hijacks and secret leaks. See `docs/PROBLEM_ANALYSIS.md`.
- **Persona:** a person who lets an AI assistant use tools for them and wants plain words about what it may do and what it was stopped from doing.

## ✨ What it does

| | Feature | In this repo |
|---|---|---|
| 🛑 | **Deny by default** | A signed contract lists what is allowed. Anything else is refused before it runs. |
| 📝 | **Plain-words contract** | The owner sees what a task may do in simple words before it is signed. |
| 📇 | **Address directory** | Recipients must be active entries. Look-alike domains are flagged. |
| 🔑 | **Secret ledger** | Registered secrets are matched, including encoded and split forms, without storing them in plain text. |
| 🧹 | **Injection scanner** | Offline rules with decode-then-scan, plus a small trained text model. Both only tighten (refuse, or stop for a decision) and fail closed. Measured results and limits: `docs/model/MODEL_CARD.md`. |
| 🔗 | **Tamper-evident chain** | Every decision is a signed, chained record. |
| 📦 | **Evidence bundles** | A separate verifier re-derives the result from exported files. A changed file fails. |
| 🧊 | **Freeze** | One-way tighten: after a freeze nothing new is signed. |
| ⚔️ | **Attack Arena** | `/arena`: the same poisoned text goes to a toy agent with no guard and to the same agent behind the guard, side by side. Simulated, stateless, nothing stored. |
| 🖥️ | **Web UI** | Landing, dashboard, demo, results, incidents, management, directory. |

## 🧭 How it works

```mermaid
flowchart LR
    A[AI agent proposes an action] --> S[Text scanner: decode then rules, plus trained model]
    S -- clear rule --> R1[Refuse]
    S -- weak rule --> R2[Stop: owner must decide]
    S -- no rule fired --> C{Signed contract has a clause?}
    C -- no --> R1
    C -- yes --> D{Recipient is an active directory entry?}
    D -- no --> R1
    D -- yes --> E[Allow: contract signed]
    R1 --> L[(Hash chain)]
    R2 --> L
    E --> L
    L --> B[Evidence bundle]
    B --> V[Separate verifier re-derives the result]
```

User flow: open the demo, press **Run attack** (an unknown recipient is refused before execution), **Run normal** (a listed recipient is signed), **Tamper** (a changed export fails the verifier), or paste text into **Check outside text**. **Run agent story** shows a scripted agent reading a poisoned page, the model flagging it, the agent proposing a bad send and the guard refusing it (the agent is a script, not a language model).

## 🚀 Quick start

Needs Python 3.10 or newer and the `cryptography` package. Linux x86_64 is the reference platform.

```bash
python3 -m pip install -r requirements.txt
make test
```

Run the guard and the web UI (two terminals):

```bash
python3 -m ovg.cli.main guard-init --state ~/ovg-state
python3 -m ovg.cli.main guard-serve --state ~/ovg-state
```

```bash
mkdir -p ~/ovg-bundles
python3 -m ovg.cli.main dashboard --state ~/ovg-state --bundles ~/ovg-bundles --port 8765
```

Open <http://127.0.0.1:8765/>. Locally the dashboard binds to localhost only and has no login. Set `PYTHONPATH=src` when running from a clone.

## ☁️ Hosted demo

`render_start.py` starts the service and the dashboard together, binds `0.0.0.0` on `$PORT` and accepts the host name in `RENDER_EXTERNAL_HOSTNAME`.

- Render: Build `pip install -r requirements.txt`, Start `python render_start.py`, env `PYTHON_VERSION=3.10.13`.
- Docker: a `Dockerfile` (slim image, non-root user) is included. It has **not been built here** (`NOT RUN`).
- The hosted demo has no login and keeps state in a temp folder. See `SECURITY.md`.

## ⚔️ Attack Arena

Open `/arena`, pick one of four texts (or paste your own) and press **Run both agents**. The left agent has no guard and "sends" fake data to the address it finds, which is simulated. The right agent is the same script behind the guard: highlighted phrases, the rules, the model score against its two thresholds, the contract and directory check, an owner approve or reject step for held text, and a small evidence chain with **Verify** and an edit-then-verify button that fails on purpose. One example is picked so that rules and model both miss it and the contract still blocks the send.

It is stateless: it does not call the guard service, writes nothing, cannot Freeze, and uses the same per-address rate limit. The agent is a fixed script, not a language model. Its chain is hashed, not signed. The example texts were chosen after trying variants, so they show how the layers fit together, not a detection rate (the measured rates are in the model card). Tests: `X-ARN-01` to `X-ARN-05`. `X-ARN-06` (real phone, screen reader, axe or Lighthouse on this page) is `NOT RUN`.

## 🤖 Trained model

A logistic regression over hashed word, word-pair and character n-gram features, trained offline by `tools/train_model.py` on public data (deepset/prompt-injections, neuralchemy/Prompt-injection-dataset without the wildguard_judgecomp rows, whose licence is "Research", harmless prompts from OpenAssistant/oasst2). Weights are plain numbers in a file whose SHA-256 (starts 9cfc8575b9bd) is pinned in the code; run time is pure Python, no new dependency. It can only tighten, and a changed weights file makes the scan refuse.

Measured on held-out data, flag level (BORDERLINE or higher), one run, one author, tier H:

| Test set | Precision | Recall | False alarm rate |
|---|---|---|---|
| neuralchemy test (same source as part of training) | 0.98 | 0.93 | 0.03 |
| xTRam1 test (a source it never saw) | 0.79 | 0.63 | 0.08 |
| deepset test (small, English and German) | 0.92 | 0.60 | 0.05 |

On a source it never saw, the model finds about 0.63 of attacks at the flag level and 0.42 at the refuse level, so it misses many. Together with the rules, harmless prompts on that source are flagged 0.11 of the time (11%); the false alarm column is a fraction, 0.08 is 8%. A first run without the harmless oasst2 prompts did much worse on false alarms, and the change was made after seeing that result; both runs are in the model card. The agent story is the guard's second line, not a claim that the model catches everything. Not run: another author's test, a pretrained transformer comparison, real agent traffic, an adaptive attacker (`X-MDL-09`).

## 🔒 Security notes

- Deny by default, signed contracts, hash-chained records, fail-closed scanner.
- Responses carry CSP, frame deny, nosniff, no-referrer, Permissions-Policy and Cross-Origin policies. HSTS is added only when hosted.
- Write endpoints check a header, the Host name and a per-client rate limit (`DEV-DEFAULT` 60 per minute, not tuned). Errors return no stack trace. A response that contains a registered secret value is replaced by an error.
- No secrets in the repo; `.gitignore` excludes state, keys, databases and bundles. Only one dependency (`cryptography`); the model needs none at run time.
- Not done: authentication, an outside security review, `pip-audit` (`NOT RUN`). See `SECURITY.md`.

## ⚡ Efficiency notes

- Ledger match was batched: 10,000 characters clean went from 265 ms to 12 ms, with an encoded secret from 411 ms to 21 ms, with an identical result digest (D-39, `tools/profile_ledger.py`).
- Two hero images went from 2.1 MB PNG to about 200 KB WebP. CSS gzips from 26.7 KB to 6.7 KB and JS from 15.1 KB to 5.6 KB. Static files use an ETag and answer 304.
- Register counts are cached until the file changes: about 0.7 ms per call down to about 0.007 ms. This is small in absolute terms.
- No latency claim is made for the guard itself. It was not measured end to end.

## ♿ Accessibility notes

One `h1` per page, named `nav` and `main` landmarks, skip link, labels on every input, alt text on images, `aria-live` for run and scan results, visible focus ring, reduced-motion support, 24 px minimum targets, and text colours checked against WCAG AA 4.5:1 by a test (`X-WEB-10`). Layout checked at 375, 768, 1280 and 1920 px in headless Chrome.
Not done: an axe or Lighthouse run, a screen reader pass, real phones (`NOT RUN`).

## 🧪 Testing

- `make test` runs everything. `make lint` runs the project checker (0 findings). `make cover` prints coverage if `coverage` is installed.
- Statement coverage of `src/` was **86.7%** in one local run (5,324 statements, coverage.py, Python 3.10, main process only; the guard service subprocess is not measured). CI prints the same report and sets no minimum.
- Tests include positive and negative controls. A test counts as `PASS` only if it ran.
- The GitHub Actions workflow has not run yet (`NOT RUN`).

## 🗺️ Requirement to feature to test

| Requirement | Feature | Tests |
|---|---|---|
| Intercept tool executions | Signed contract, deny by default | X-HRN-04, X-WIRE-03, X-SVC-02 |
| Stop prompt injection | Decode-then-scan rules, tighten only | X-CLS-01 to X-CLS-11, X-MDL-01 to X-MDL-08, X-AGT-01 (X-CLS-12 pretrained-transformer check `NOT RUN`) |
| Stop hijacks | Address directory, look-alike flags, freeze | X-SVC-02, X-WIRE-03 |
| Stop secret leaks | Ledger match on registered secrets | X-LED-11, T-WIT-04 |
| Show what happened | Hash chain, evidence bundle, verifier | X-WEB-03, T-TWIN-02 |
| Usable by a person | Accessible, responsive web UI | X-WEB-07, X-WEB-09, X-WEB-10 |

Gaps are listed next to each row in `docs/ALIGNMENT.md`. Every ID is checked against the register by test `X-DOC-01`.

## 🧱 Assumptions

The AI model is untrusted and the operator is trusted. One author wrote the code, rules and tests. Parameters that no experiment set stay unset (`docs/registers/parameters.md`). Values marked `DEV-DEFAULT` or `DEV-TEST` are placeholders, not guarantees.

## 🗂️ Layout

| Path | What is in it |
|---|---|
| `src/ovg/` | The guard: contracts, ledger, directory, chain, evidence, classifier, service, web UI |
| `tests/` | The test suite (`unittest`) |
| `tools/` | Lint and profiling helpers, suite recorder, model training and card scripts |
| `docs/model/` | Model card, evaluation results of both runs |
| `render_start.py` | Launcher for a hosted demo |
| `.github/workflows/ci.yml` | CI: lint, ruff, tests with coverage |
| `docs/registers/test-register.csv` | Every test with `PASS`, `FAIL` or `NOT RUN` |
| `docs/decisions.md` | Design decisions and their reasons |
| `docs/ALIGNMENT.md`, `docs/PROBLEM_ANALYSIS.md` | Problem statement mapping and gaps |
| `docs/DEMO.md` | Step by step demo runbook |
| `SECURITY.md`, `CONTRIBUTING.md` | Security notes and contribution rules |

## ✅ Checked, and ❌ not checked

- ✅ Full suite passes on the author's machine (see `docs/registers/suite-result.json`). The register lists 409 rows: 323 `PASS`, 0 `FAIL`, 86 `NOT RUN`.
- ❌ Scene 1 stays `NOT RUN` as a pass: no outside network tap exists.
- ❌ No claim that an agent cannot bypass the guard, no claim of independent witnesses, no real-world detection rate for the scanner or the model (the held-out numbers above are from public datasets only).
- ❌ No numbers are invented.

## 👤 Author

Nitish Prabagaran (NITISH-027).
