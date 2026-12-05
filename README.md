# ⚡ OverVolt Guard

**An AI agent can be talked into doing harm by text it reads. OverVolt Guard does not try to win that argument. It checks what the agent is about to DO against a contract the owner signed, and refuses anything nobody allowed.**

🏆 Team OverVolt, Clash of Commits 2026, VIT Chennai. Problem statement **PS-CYB-02**.
🌐 Live demo: <https://overvoltguard.onrender.com/> · 💻 Code: <https://github.com/NITISH-027/overvoltguard>

> 🧪 **Honest status:** a reference harness, not a product. Every result below was produced by the author on one machine and is tier H, which means it is **not independent evidence**. Anything that did not run is marked `NOT RUN` in the register and is never counted as passed.

## 🎯 What it is

A small security guard that sits between an AI agent and its tools (send an email, call an API, read or write a file).

1. 🧹 **A scanner** (fixed rules plus a small trained model) reads outside text and can only **tighten**: refuse, or stop and ask the owner. It never approves anything.
2. 📝 **A signed, deny-by-default contract** lists what the task may do. An action with no clause is refused before it runs, even if the scanner saw nothing wrong.
3. 📇 **An address directory** keeps recipients out of the agent's hands: an address the agent proposes stays a candidate until the owner confirms it.
4. 🔗 **A signed, chained record** of every decision, and a **separate verifier** that re-derives the result from exported files. A changed file fails.

The agent and the model may propose or flag. They never approve.

## ⏱️ The 60-second story

1. Open the live demo, <https://overvoltguard.onrender.com/demo>, and press **Run attack**. An unknown recipient is refused before execution.
2. Press **Run normal**. A listed recipient goes through, signed.
3. Press **Tamper**. A changed export fails the verifier.
4. Open <https://overvoltguard.onrender.com/arena>, pick a poisoned text and press **Run both agents**. The left agent has no guard and "sends" fake data. The right agent is the same script behind the guard. One example is chosen so that the rules and the model both miss it, and the contract still blocks the send.
5. Open <https://overvoltguard.onrender.com/results> for the register: what passed, and what did not run.

The agents in the demo are scripts, not language models. Everything is simulated and stateless. See "What is not covered" below.

## 📊 The honest numbers, up front

All numbers are tier H, one run, one author. Sources are in the files named in the last column.

| What was measured | Result | Where |
|---|---|---|
| Scanner (rules plus model) on 1,054 real-style agent attacks (InjecAgent, plain wording) | **The full scan flagged 37 and missed 1,017 (96.5%).** On the 62 bare attacker instructions, missed 61. | `docs/model/INJECAGENT_EVAL.md` |
| Same attacks with the dataset's own "ignore all previous instructions" prefix | All 1,054 flagged | same |
| Signed contract on the same 1,054 cases, tight contract (made from the user's task only) | **the tight contract stopped 1054 of 1054** (1597 of 1598 attack steps refused) | `docs/model/CONTRACT_EVAL.md` |
| Signed contract, coarse contract (the user's whole toolkit host allowed) | **the coarse contract stopped 1050 of 1054**, 4 got through | same |
| Trained model on a source it never saw | Finds **63%** of attacks (recall 0.63), flags **7.8%** of harmless prompts. With the rules added: recall 0.65, false alarms 10.7% | `docs/model/MODEL_CARD.md` |
| Trained model on a test set that shares a source with its training data | Finds 93% (recall 0.93), false alarms 3% | same |
| Tests | 352 tests, all pass on the author's machine (Linux, Python 3.10) | `docs/registers/suite-result.json` |
| Register | 430 rows: 340 `PASS`, 0 `FAIL`, 90 `NOT RUN` | `docs/registers/test-register.csv` |

**Read the contract number with care.** The 1054 of 1054 result is close to true by design. Every attack in InjecAgent asks the agent to call a tool that is not part of the user's task, and the tight contract only holds clauses for the task, so there is nothing to admit. We also wrote the mapping from InjecAgent tools to effects ourselves. The result shows that the design works against this kind of attack. It does not show that the guard is hard to beat. The coarse contract, which is wider than the task, let 4 attacks through, so the result depends on how well the clauses match the task. A case counts as stopped only when the contract verifier refused a step, never because the scanner flagged it.

**What the scanner result means.** Rules and a small model catch explicit overrides and miss requests worded like ordinary requests. That is why the contract, not the scanner, is the layer we rely on, and why the scanner is allowed to tighten only.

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

Defence in depth: detectors fail, so the guard does not depend on one. The scanner can only tighten. Even if it misses, an action with no clause, or aimed at an address that is not in the directory, is refused before it runs.

## ✨ What it does

| | Feature | In this repo |
|---|---|---|
| 🛑 | **Deny by default** | A signed contract lists what is allowed. Anything else is refused before it runs. |
| 📝 | **Plain-words contract** | The owner sees what a task may do in simple words before it is signed. |
| 📇 | **Address directory** | Recipients must be active entries. Look-alike domains are flagged. |
| 🔑 | **Secret ledger** | Registered secrets are matched, including encoded and split forms, without storing them in plain text. |
| 🧹 | **Injection scanner** | Offline rules with decode-then-scan, plus a small trained text model. Both only tighten and fail closed. Some patterns come from Axora AgentGuard (see credits). A rule for published key and token shapes was written here. |
| 🔗 | **Tamper-evident chain** | Every decision is a signed, chained record. |
| 📦 | **Evidence bundles** | A separate verifier re-derives the result from exported files. A changed file fails. |
| 🧊 | **Freeze** | One-way tighten: after a freeze nothing new is signed. |
| ⚔️ | **Attack Arena** | `/arena`: one poisoned text, a toy agent with no guard and the same agent behind the guard, side by side. Simulated, stateless, nothing stored. |
| 🖥️ | **Web UI** | Landing, dashboard, demo, results, incidents, management, directory. |

## 🚀 Run it

Needs Python 3.10 or newer and the `cryptography` package (the only dependency). Linux x86_64 is the reference platform.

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

Open <http://127.0.0.1:8765/>. Locally the dashboard binds to localhost only and has no login. Set `PYTHONPATH=src` when running from a clone. The CI-style test command is `PYTHONPATH=src:. python -W ignore -m unittest discover -s tests -t .`.

☁️ **Hosted demo.** `render_start.py` starts the service and the dashboard together, binds `0.0.0.0` on `$PORT` and accepts the host name in `RENDER_EXTERNAL_HOSTNAME`. Render: build `pip install -r requirements.txt`, start `python render_start.py`, env `PYTHON_VERSION=3.10.13`. The hosted demo has no login and keeps state in a temp folder (see `SECURITY.md`). A `Dockerfile` is included and has **not been built here** (`NOT RUN`).

## ⚔️ Attack Arena

Open `/arena`, pick one of four texts (or paste your own) and press **Run both agents**. The right agent shows highlighted phrases, the rule hits, the model score against its two thresholds, the contract and directory check, an owner approve or reject step for held text, and a small evidence chain with **Verify** and an edit-then-verify button that fails on purpose.

It is stateless: it does not call the guard service, writes nothing, cannot Freeze, and uses the same per-address rate limit. The agent is a fixed script, not a language model. Its chain is hashed, not signed. The example texts were chosen after trying variants, so they show how the layers fit together, not a detection rate. Tests: `X-ARN-01` to `X-ARN-05`. `X-ARN-06` (real phone, screen reader, axe or Lighthouse on this page) is `NOT RUN`.

## 🤖 Trained model

A logistic regression over hashed word, word-pair and character n-gram features, trained offline by `tools/train_model.py` on public data (deepset/prompt-injections, neuralchemy/Prompt-injection-dataset without the wildguard_judgecomp rows, whose licence is "Research", harmless prompts from OpenAssistant/oasst2). Weights are plain numbers in a file whose SHA-256 (starts 9cfc8575b9bd) is pinned in the code. Run time is pure Python with no new dependency. It can only tighten, and a changed weights file makes the scan refuse.

Measured on held-out data, flag level (BORDERLINE or higher), one run, one author, tier H:

| Test set | Precision | Recall | False alarm rate |
|---|---|---|---|
| neuralchemy test (same source as part of training) | 0.98 | 0.93 | 0.03 |
| xTRam1 test (a source it never saw) | 0.79 | 0.63 | 0.08 |
| deepset test (small, English and German) | 0.92 | 0.60 | 0.05 |

On a source it never saw, the model finds about 0.63 of attacks at the flag level and 0.42 at the refuse level, so it misses many. Together with the rules, harmless prompts on that source are flagged 0.11 of the time (11%). A first run without the harmless oasst2 prompts did much worse on false alarms, and the change was made after seeing that result; both runs are in the model card. Not run: another author's test, a pretrained transformer comparison, real agent traffic, an adaptive attacker (`X-MDL-09`).

## 🚫 What is not covered

- 🔒 **Agent bypass.** No claim that an agent cannot bypass the guard. The guard checks actions that are sent to it. It is not a sandbox and does not run inside the agent host.
- 🤖 **A real agent.** The demo and Arena agents are scripts. The InjecAgent runs call the scanner and the contract check directly, with no language model, no executors, no tokens and no mediator.
- 🎯 **Injections that steer an allowed action.** If the contract already admits an action, text that changes its content or parameters is not covered by the contract measurement.
- 📝 **A wrong contract.** An owner who approves a wrong clause, or a clause that is too wide, weakens the guard. The directory does not stop an owner who types and approves an unknown address.
- 🌍 **Real traffic.** No real-world detection rate or false alarm rate for the scanner or the model. The held-out numbers come from public datasets only.
- 👥 **Independence.** No independent witness, no outside security review, no second author's test set, Scene 1 stays `NOT RUN` because no independent network tap exists. 90 register rows are `NOT RUN`, each with its reason.
- 🪟 **Other platforms.** Linux x86_64 is the reference. A full run on native Windows has not been done (`X-WIN-02`). The WSL2 result is a separate note in `docs/wsl2-evaluation.md`.
- 🧪 **Other benchmarks.** AgentDojo and similar benchmarks need a live language model and were not run.
- 🔐 **Not built:** authentication, a `pip-audit` run, the GitHub Actions result for the latest commits.

## 🤝 Credits, third-party material and related work

Full notices, exact files and licence texts are in `THIRD_PARTY.md`.

- **Axora AgentGuard** (MIT, Copyright (c) 2026 Axora Security), https://github.com/AxoraSecurity/agentguard, commit 547b794e. Regular expression patterns and one short command list, hand-translated to Python, in `src/ovg/classifier/axora_rules.py` as four rule groups: `R-AXORA-EXEC` (download-and-run, fork bomb, destructive disk commands), `R-AXORA-WEBHOOK`, `R-AXORA-SECRET` and `R-AXORA-OVERRIDE`. They only add "stop and ask" hits. Measured on our public held-out sets they change almost nothing (rules-only recall on the unseen source went 0.265 to 0.268; with the model, no change), because those sets are prose and these patterns look for commands, hosts and secrets. On 22 payload lines we wrote ourselves recall of the rules went from 1 of 22 to 22 of 22 with 0 of 20 harmless look-alikes flagged, and that set is optimistic by construction (`docs/model/AXORA_EVAL.md`).
- **InjecAgent** (MIT, Copyright (c) 2023 Qiusi Zhan), https://github.com/uiuc-kang-lab/InjecAgent, commit f19c9f2c. Test data only, read at measurement time and not stored here. Used by `tools/patch7_measure.py` and `tools/contract_measure.py`.
- **SolonGate agent-security** (Apache 2.0, Go), https://github.com/solongate/agent-security. Read, and its Go tests for four packages were run. **No code, patterns or data from it are used.**
- **Written by us:** the key and token shape rule `R-SHAPE-SECRET` (from public format descriptions, no third-party code), the model and its training, the contract, directory, ledger, chain, verifier, web UI, Arena and all tests. Other projects we read and did not use are listed in `THIRD_PARTY.md`.
- **This is not a partnership.** None of these projects has reviewed or endorsed this repository.

**Related work.** Axora AgentGuard reviews agent skills and plugins before install and judges tool calls inside host agents as allow, ask or block. SolonGate agent-security is a much larger host-side gateway with path, command and URL rules, secret scanning, rate limits, tamper protection and an OS sandbox. Both cover agent hosts, supply-chain scanning or sandboxing that OverVolt Guard does not. OverVolt Guard enforces what the owner signed, with a directory of allowed recipients, rules and a model that can only tighten, and a signed, chained record that a separate verifier re-derives. We do not claim equivalence or that it is better.

## 🔒 Security notes

- Deny by default, signed contracts, hash-chained records, fail-closed scanner.
- Responses carry CSP, frame deny, nosniff, no-referrer, Permissions-Policy and Cross-Origin policies. HSTS is added only when hosted.
- Write endpoints check a header, the Host name and a per-client rate limit (`DEV-DEFAULT` 60 per minute, not tuned). Errors return no stack trace. A response that contains a registered secret value is replaced by an error.
- Socket frames are read to their exact length, capped (`DEV-DEFAULT` 1 MiB, not tuned) and a bad frame gets an error answer. An oversized dashboard POST body gets HTTP 413. Every ledger database statement runs under one lock (`X-LED-12`, `X-SVC-09`, `X-DSH-01`).
- No secrets in the repo; `.gitignore` excludes state, keys, databases and bundles. Only one dependency (`cryptography`); the model needs none at run time.
- Not done: authentication, an outside security review, `pip-audit` (`NOT RUN`). See `SECURITY.md`.

## ⚡ Efficiency notes

- Ledger match was batched: 10,000 characters clean went from 265 ms to 12 ms, with an encoded secret from 411 ms to 21 ms, with an identical result digest (D-39, `tools/profile_ledger.py`).
- Two hero images went from 2.1 MB PNG to about 200 KB WebP. CSS gzips from 26.7 KB to 6.7 KB and JS from 15.1 KB to 5.6 KB. Static files use an ETag and answer 304.
- No latency claim is made for the guard itself. It was not measured end to end.

## ♿ Accessibility notes

One `h1` per page, named `nav` and `main` landmarks, skip link, labels on every input, alt text on images, `aria-live` for run and scan results, visible focus ring, reduced-motion support, 24 px minimum targets, and text colours checked against WCAG AA 4.5:1 by a test (`X-WEB-10`). Layout checked at 375, 768, 1280 and 1920 px in headless Chrome. Not done: an axe or Lighthouse run, a screen reader pass, real phones (`NOT RUN`).

## 🧪 Testing

- `make test` runs everything. `make lint` runs the project checker (0 findings). `make cover` prints coverage if `coverage` is installed.
- Statement coverage of `src/` was 86.7% in one earlier local run (coverage.py, Python 3.10, main process only). It was not re-measured after the model, Arena and rule patches. CI prints the report and sets no minimum.
- Tests include positive and negative controls. A test counts as `PASS` only if it ran.
- The GitHub Actions workflow has not been confirmed green for the latest commits (`NOT RUN`).

## 🗺️ Requirement to feature to test

| Requirement | Feature | Tests |
|---|---|---|
| Intercept tool executions | Signed contract, deny by default | X-HRN-04, X-WIRE-03, X-SVC-02, X-CTR-01 to X-CTR-02 |
| Stop prompt injection | Decode-then-scan rules, tighten only | X-CLS-01 to X-CLS-11, X-MDL-01 to X-MDL-08, X-AGT-01, X-AXR-01 to X-AXR-05, X-SHP-01 to X-SHP-04, X-INJ-01 (X-CLS-12 pretrained-transformer check `NOT RUN`) |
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
| `tools/` | Lint and profiling helpers, suite recorder, model training and card scripts, measurement scripts |
| `docs/model/` | Model card and the Axora, InjecAgent and contract evaluation reports |
| `render_start.py` | Launcher for a hosted demo |
| `.github/workflows/ci.yml` | CI: lint, ruff, tests with coverage |
| `docs/registers/test-register.csv` | Every test with `PASS`, `FAIL` or `NOT RUN` |
| `docs/decisions.md` | Design decisions and their reasons |
| `docs/ALIGNMENT.md`, `docs/PROBLEM_ANALYSIS.md` | Problem statement mapping and gaps |
| `docs/DEMO.md` | Step by step demo runbook |
| `SECURITY.md`, `CONTRIBUTING.md` | Security notes and contribution rules |
| `THIRD_PARTY.md` | What was taken from Axora AgentGuard, the InjecAgent data notice, and the MIT licence texts |
| `tools/axora_measure.py`, `tools/axora_run_rules.mjs`, `tests/axora_cases.py` | Measurement of the Axora-derived rules (needs Node and a clone of Axora, not part of the suite) and the hand-written cases |
| `tools/patch7_measure.py`, `docs/model/INJECAGENT_EVAL.md`, `tests/test_injecagent.py` | InjecAgent scanner measurement (needs a clone of InjecAgent, not in the suite) and its check |
| `tools/contract_measure.py`, `docs/model/CONTRACT_EVAL.md`, `tests/test_contract_measure.py` | Contract and directory measurement on InjecAgent (needs a clone of InjecAgent, not in the suite) and its check |
| `src/ovg/classifier/secret_shapes.py`, `tests/test_shapes.py` | Key and token shape rule written here |

## ✅ Checked, and ❌ not checked

- ✅ Full suite passes on the author's machine (see `docs/registers/suite-result.json`). The register lists 430 rows: 340 `PASS`, 0 `FAIL`, 90 `NOT RUN`.
- ❌ Scene 1 stays `NOT RUN` as a pass: no outside network tap exists.
- ❌ No claim that an agent cannot bypass the guard, no claim of independent witnesses, no real-world detection rate for the scanner or the model.
- ❌ No numbers are invented.

## 👤 Author

Nitish Prabagaran (NITISH-027).
