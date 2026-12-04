# ⚡ OverVolt Guard

**Live security guard for AI assistants and tools.** A pre-execution check that stands between an AI agent and its tools. The model is untrusted: it may propose an action, it never authorises one.

🏆 Team OverVolt, Clash of Commits 2026, VIT Chennai. Problem statement PS-CYB-02.

> 🧪 **Honest status:** reference harness, not a product. All evidence is tier H: same author, same machine, same kernel. It is not independent evidence. Items that did not run are marked `NOT RUN` in the register and are never counted as passed.

## ✨ What it does

| | Feature | In this repo |
|---|---|---|
| 🛑 | **Deny by default** | A signed contract lists what is allowed. Anything else is refused before it runs. |
| 📝 | **Plain-words contract** | The owner sees what a task may do in simple words before it is signed. |
| 📇 | **Address directory** | Recipients must be active entries. Look-alike domains are flagged. |
| 🔑 | **Secret ledger** | Registered secrets are matched, including encoded and split forms, without storing them in plain text. |
| 🧹 | **Injection scanner** | Offline rules plus decode-then-scan. It can only tighten (refuse or stop for a decision) and fails closed. No model, no measured detection rate. |
| 🔗 | **Tamper-evident chain** | Every decision is a signed, chained record. |
| 📦 | **Evidence bundles** | A separate verifier re-derives the result from exported files. A changed file fails. |
| 🧊 | **Freeze** | One-way tighten: after a freeze nothing new is signed. |
| 🖥️ | **Web UI** | Landing, dashboard, demo, results, incidents, management, directory. Local only. |

## 🚀 Quick start

Needs Python 3.10 or newer and the `cryptography` package. Linux x86_64 is the reference platform.

```bash
python3 -m pip install --user cryptography
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1
python3 -W ignore -m unittest discover -s tests -t .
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

Then open <http://127.0.0.1:8765/>. The dashboard binds to localhost only and has no login.

## 🗺️ Layout

| Path | What is in it |
|---|---|
| `src/ovg/` | The guard: contracts, ledger, directory, chain, evidence, classifier, service, web UI |
| `tests/` | The test suite (`unittest`) |
| `tools/` | Lint and profiling helpers, suite recorder |
| `render_start.py` | Launcher for a hosted demo (Render): binds `$PORT`, no login |
| `.github/workflows/ci.yml` | CI: lint and tests on push (not yet run on GitHub) |
| `docs/registers/test-register.csv` | Every test with `PASS`, `FAIL` or `NOT RUN` |
| `docs/registers/parameters.md` | Parameter values. Unset ones stay unset |
| `docs/decisions.md` | Design decisions and their reasons |
| `docs/ALIGNMENT.md` | How the repo maps to PS-CYB-02, with the gaps |
| `docs/DEMO.md` | Step by step demo runbook |

## ✅ Checked, and ❌ not checked

- ✅ Full suite passes on the author's machine (see `docs/registers/suite-result.json`). The register lists 388 rows: 304 `PASS`, 0 `FAIL`, 84 `NOT RUN`.
- ❌ Scene 1 stays `NOT RUN` as a pass: no outside network tap exists.
- ❌ No claim that an agent cannot bypass the guard, no claim of independent witnesses, no real-world detection rate for the scanner.
- ❌ No numbers are invented. Values marked `DEV-DEFAULT` or `DEV-TEST` are placeholders, not guarantees.

## 👤 Author

Nitish Prabagaran (NITISH-027). Local development repository.
