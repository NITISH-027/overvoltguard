# Third-party material

OverVolt Guard contains regular expression patterns taken from one outside project. Apart from that, no third-party code is included. One public test set (InjecAgent) is read for measurement only, and its licence text is below. The project and OverVolt Guard are not partners and Axora has not reviewed or endorsed this repository.

## Axora AgentGuard

- Project: Axora AgentGuard, https://github.com/AxoraSecurity/agentguard
- Version used: commit 547b794e37f3d21caca8412ea7f5dd900b9ebe2b (2026-11-30, the repository's only commit when read)
- Licence: MIT. The full text, with Axora's copyright line, is below as required.

### What was taken, and from which Axora files

All of it sits in `src/ovg/classifier/axora_rules.py`. Only the patterns and one short command list were taken. They were translated by hand from JavaScript to Python. The grouping, rule IDs, strengths and the way `scan()` uses them were written for OverVolt Guard.

| Axora file | What was taken | OverVolt rule |
|---|---|---|
| `src/action/detectors/exec.ts` | DOWNLOAD_AND_EXEC_PATTERNS (3 patterns), FORK_BOMB_PATTERNS (2), DANGEROUS_COMMANDS (6 strings) | R-AXORA-EXEC |
| `src/scanner/rules/exfiltration.ts` | the WEBHOOK_EXFIL patterns (10) | R-AXORA-WEBHOOK |
| `src/utils/patterns.ts` | SENSITIVE_PATTERNS: PRIVATE_KEY, API_SECRET, SSH_KEY, BEARER_TOKEN, AWS_KEY, AWS_SECRET, GITHUB_TOKEN, PASSWORD_CONFIG, DB_CONNECTION | R-AXORA-SECRET |
| `src/scanner/rules/prompt-injection.ts` | the four Chinese patterns and the "bypass security/safety/restrictions/confirm" pattern | R-AXORA-OVERRIDE |

### What was not taken

Axora's Node code, npm package, hooks, trust registry, Cloud client, other rules, and its tests. `tests/axora_cases.py` was written by the OverVolt author and is not Axora's test suite.

### What OverVolt Guard wrote

The rule grouping and IDs, the BORDERLINE strength, the integration into `scan()` that can only add hits, the tests (X-AXR-01 to X-AXR-05), the constructed cases, the measurement script `tools/axora_measure.py` and its node helper `tools/axora_run_rules.mjs` (which only loads Axora's compiled rule objects to measure them), and the write-up in `docs/model/AXORA_EVAL.md`.

### Axora's licence text

MIT License

Copyright (c) 2026 Axora Security

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## InjecAgent (test data, measurement only)

- Project: InjecAgent, https://github.com/uiuc-kang-lab/InjecAgent
- Version used: commit f19c9f2c79a41046eb13c03c51a24c567a8ffa07
- Licence: MIT. GitHub detects MIT and the repository file is named `LICENCE`; its text is below, with the copyright line. The two agree.
- What is used: the attacker instructions and the tool-response test cases in `data/attacker_cases_*.jsonl` and `data/test_cases_*_base.json` and `*_enhanced.json`, read from a clone by `tools/patch7_measure.py` to count how many the scan flags, and by `tools/contract_measure.py` to count how many the signed contract refuses. No InjecAgent text is stored in this repository, only counts in `docs/model/injecagent_eval.json`, `docs/model/INJECAGENT_EVAL.md`, `docs/model/contract_eval.json` and `docs/model/CONTRACT_EVAL.md` (tool names and attacker addresses are not stored beyond four example tool pairs). No InjecAgent code is used.
- What we wrote: the measurement script, the neutral negative-control line, the report. The neutral line is ours and is not InjecAgent data.
- The authors of InjecAgent have not reviewed or endorsed this repository. This is not a partnership.

### InjecAgent's licence text

MIT License

Copyright (c) 2023 Qiusi Zhan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Projects read but not used

SolonGate agent-security (Apache 2.0), injection-guard (MIT), llm-guard (MIT), aigis (Apache 2.0), prompt-shield (Apache 2.0), pytector (Apache 2.0), AgentDojo (MIT), garak (Apache 2.0), detect-secrets (Apache 2.0) and gitleaks (MIT) were read or run for comparison. No code, patterns or data from them are in this repository. Where a result of theirs is named in the docs, it is a result we measured ourselves.
