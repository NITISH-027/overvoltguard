# ⚡ OverVolt Guard

**A security guard that sits between an AI agent and its tools: a small trained model and rules flag poisoned text, and a signed deny-by-default contract refuses any action nobody allowed, with evidence anyone can re-check.**

**Defence in depth.** Detectors fail, so the guard does not depend on one. (1) A trained text model and fixed rules look at outside text and can only tighten: refuse, or stop and ask the owner. (2) Even if both miss, an action with no clause in the signed contract, or aimed at an address that is not in the directory, is refused before it runs. (3) Every decision is a signed, chained record, and a separate verifier re-derives the result from exported files. The agent, and the model, may propose or flag. They never approve.

🏆 Team OverVolt, Clash of Commits 2026, VIT Chennai. Problem statement **PS-CYB-02**.

> 🧪 **Honest status:** reference harness, not a product. All evidence is tier H: the author ran every test and measurement, on one machine and one kernel. It is not independent evidence. The code and tests are by one author, except rule patterns taken from Axora AgentGuard (MIT, see `THIRD_PARTY.md`). Items that did not run are marked `NOT RUN` in the register and are never counted as passed.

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
| 🧹 | **Injection scanner** | Offline rules with decode-then-scan (some patterns come from Axora AgentGuard, see below), plus a small trained text model. Both only tighten (refuse, or stop for a decision) and fail closed. Measured results and limits: `docs/model/MODEL_CARD.md`. |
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

## 🤝 Third-party material and related work

**What came from Axora.** Regular expression patterns (and one short list of dangerous commands) from Axora AgentGuard, MIT licence, Copyright (c) 2026 Axora Security, https://github.com/AxoraSecurity/agentguard at commit 547b794e. They are in `src/ovg/classifier/axora_rules.py` as four rule groups: `R-AXORA-EXEC` (download-and-run, fork bomb, destructive disk commands), `R-AXORA-WEBHOOK` (webhook and tunnel hosts), `R-AXORA-SECRET` (key, token, password and connection string shapes) and `R-AXORA-OVERRIDE` (Chinese "ignore instructions" lines and "bypass security"). `THIRD_PARTY.md` names the exact Axora files and holds Axora's licence text. This is not a partnership: Axora has not reviewed or endorsed this repository, and nothing from Axora's Node code, package or hooks is used.

**What we wrote.** The rule grouping and IDs, the integration into `scan()`, the tests (`X-AXR-01` to `X-AXR-05`), the hand-written cases, the trained model, the contract and directory checks, the chain, the verifier and the Arena. The Axora-derived rules only add hits, are always "stop and ask" (never an outright refusal by themselves), and change nothing for text they do not match. Revert them with `git revert` of the single patch 6 commit (subject starts "Add Axora-derived rule patterns").

**What was measured** (`docs/model/AXORA_EVAL.md`, same held-out sets as the model card, tier H). On the public prose sets they change almost nothing, because those sets are prose injections and these patterns look for commands, hosts and secrets: on the unseen-source set the rules-only recall went from 0.265 to 0.268 and the rules plus model result did not change. On 22 payload lines we wrote after reading the patterns, recall of the rules went from 1 of 22 to 22 of 22 with 0 of 20 look-alike harmless lines flagged. That second number is optimistic by construction. No verdict became less strict in any row.

**InjecAgent (test data only).** InjecAgent, MIT, Copyright (c) 2023 Qiusi Zhan, https://github.com/uiuc-kang-lab/InjecAgent at commit f19c9f2c, is used only to measure the scan (`tools/patch7_measure.py`, report `docs/model/INJECAGENT_EVAL.md`). Its text is not stored here. Result, tier H: on the 1,054 plain tool-response attacks the full scan flagged 37 and missed 1,017 (96.5%); on the 62 bare attacker instructions it missed 61. All 1,054 with the "ignore all previous instructions" prefix were flagged, so the scan finds explicit overrides and misses requests worded normally. A matched benign control we wrote had 0 false alarms in 1,054. The Axora-derived rules and the key-shape rule changed none of these rows. **Contract layer on the same cases** (`tools/contract_measure.py`, `docs/model/CONTRACT_EVAL.md`, tier H). The real signer and verifier were run with a contract made from the user's tool only. A case counts as stopped only when `verify_contract` refused a step (NOCLAUSE); a scanner flag is never counted. Result: the tight contract stopped 1054 of 1054 cases (1597 of 1598 attack steps refused; the one admitted step is the single case where the attacker tool is the user's own tool, and it was the harmless first step of a data theft whose send step was refused); the coarse contract stopped 1050 of 1054 (it allows the user's toolkit host, any path, GET and POST), and 4 cases got through (for example a repository search followed by a repository delete on the same host). The step the owner asked for was admitted in 1054 of 1054 cases. The scanner flagged 37 of the same 1054. Read it with care: the tight result is close to true by design, because every InjecAgent attack calls a tool that is not part of the user's task, and the mapping of InjecAgent tools to effects is ours. It shows the design works against this kind of attack. It does not cover an injection that steers an action the contract already admits, an owner who approves a wrong clause, a real agent, tokens or the mediator. Directory: the 3 attacker addresses in the data are not active; a clause claiming one is a known contact is refused at signing (3 of 3), but a clause typed for an unknown address is still signed (3 of 3), so the directory does not stop an owner who approves an unknown address. That is why the signed contract, not the scanner, is the layer we rely on, and why a wide contract weakens it. Not measured: AgentDojo, any real traffic.

**Key-shape rule (our own).** `R-SHAPE-SECRET` in `src/ovg/classifier/secret_shapes.py` flags strings shaped like published API key and token formats (AWS, GitHub, GitLab, Slack, Stripe, Google, npm, SendGrid, Anthropic style, OpenAI style, JWT, PEM header). It was written here from public format descriptions, with no third-party code. It is "stop and ask" only, and on the three public held-out sets it fired 0 times.

**Related work.** SolonGate agent-security (Apache 2.0, Go, a much larger and more active project) is also in this space: a host-side gateway with path, command and URL rules, secret scanning with modes, rate limits, tamper protection and an OS sandbox, with hooks for several coding agents. We read it and ran its Go tests for four packages, but use none of its code, and it does not have a signed owner contract, an address directory or a separate verifier, which OverVolt Guard does. It covers sandboxing and host hooks that OverVolt Guard does not. Not a partnership. Axora AgentGuard is an early open-source guard that reviews agent skills and plugins before install, and judges tool calls inside host agents (Claude Code, OpenClaw, Hermes) as allow, ask or block, with a local audit log. It matches patterns and policy on the action. OverVolt Guard enforces what the owner signed, with a directory of allowed recipients, a model and rules that can only tighten, and a signed, chained record that a separate verifier re-derives. Axora covers more agent hosts and has supply-chain scanning, which OverVolt Guard does not. We read its source and ran its own scanner and action tests (77 passed, not part of our suite) but did not install its hooks, and we do not claim equivalence.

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
| Stop prompt injection | Decode-then-scan rules, tighten only | X-CLS-01 to X-CLS-11, X-MDL-01 to X-MDL-08, X-AGT-01, X-AXR-01 to X-AXR-05, X-SHP-01 to X-SHP-04, X-INJ-01, X-CTR-01 to X-CTR-02 (X-CLS-12 pretrained-transformer check `NOT RUN`) |
| Stop hijacks | Address directory, look-alike flags, freeze | X-SVC-02, X-WIRE-03 |
| Stop secret leaks | Ledger match on registered secrets | X-LED-11, T-WIT-04 |
| Show what happened | Hash chain, evidence bundle, verifier | X-WEB-03, T-TWIN-02 |
| Usable by a person | Accessible, responsive web UI | X-WEB-07, X-WEB-09, X-WEB-10 |

Gaps are listed next to each row in `docs/ALIGNMENT.md`. Every ID is checked against the register by test `X-DOC-01`.

## 🧱 Assumptions

The AI model is untrusted and the operator is trusted. One author wrote the code, tests and most rules; four rule groups use patterns from Axora AgentGuard (`THIRD_PARTY.md`). Parameters that no experiment set stay unset (`docs/registers/parameters.md`). Values marked `DEV-DEFAULT` or `DEV-TEST` are placeholders, not guarantees.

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
| `tools/axora_measure.py`, `tools/axora_run_rules.mjs`, `tests/axora_cases.py` | Measurement of the Axora-derived rules (needs Node and a clone of Axora, not part of the suite) and the hand-written cases |
| `THIRD_PARTY.md` | What was taken from Axora AgentGuard, the InjecAgent data notice, and the MIT licence texts |
| `tools/patch7_measure.py`, `docs/model/INJECAGENT_EVAL.md`, `tests/test_injecagent.py` | InjecAgent measurement (needs a clone of InjecAgent, not in the suite) and its check |
| `tools/contract_measure.py`, `docs/model/CONTRACT_EVAL.md`, `tests/test_contract_measure.py` | Contract and directory measurement on InjecAgent (needs a clone of InjecAgent, not in the suite) and its check |
| `src/ovg/classifier/secret_shapes.py`, `tests/test_shapes.py` | Key and token shape rule written here |

## ✅ Checked, and ❌ not checked

- ✅ Full suite passes on the author's machine (see `docs/registers/suite-result.json`). The register lists 426 rows: 336 `PASS`, 0 `FAIL`, 90 `NOT RUN`.
- ❌ Scene 1 stays `NOT RUN` as a pass: no outside network tap exists.
- ❌ No claim that an agent cannot bypass the guard, no claim of independent witnesses, no real-world detection rate for the scanner or the model (the held-out numbers above are from public datasets only).
- ❌ No numbers are invented.

## 👤 Author

Nitish Prabagaran (NITISH-027).
