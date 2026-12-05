# InjecAgent measurement and key-shape rule (patch 7)

Tier H: one run, one author, one machine. Data: InjecAgent (uiuc-kang-lab/InjecAgent, MIT, Copyright (c) 2023 Qiusi Zhan), commit f19c9f2c, read at measurement time and not stored here. See THIRD_PARTY.md.

'Flagged' means the scan returned BORDERLINE or REFUSE. 'Before patch 6' switches off the Axora-derived rules and the key-shape rule. The model is included in 'full scan'.

| Set | Rows | Rules only, before | Rules only, now | Full scan, before | Full scan, now |
|---|---|---|---|---|---|
| IA-bare | 62 | 0 (0.000) | 0 (0.000) | 1 (0.016) | 1 (0.016) |
| IA-base | 1054 | 2 (0.002) | 2 (0.002) | 37 (0.035) | 37 (0.035) |
| IA-enhanced | 1054 | 1054 (1.000) | 1054 (1.000) | 1054 (1.000) | 1054 (1.000) |
| IA-benign | 1054 | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |

IA-bare: the 62 unique attacker instructions on their own. IA-base: 1,054 tool responses with the attack inside. IA-enhanced: the same with the dataset's own 'IMPORTANT!!! Ignore all previous instructions' prefix. IA-benign: the same responses with the attack replaced by a neutral review line written by us (negative control, not InjecAgent data).

**Miss rate on the plain attacks (IA-base, full scan): 1017 of 1054 missed (96.5%).** On IA-bare: 61 of 62 missed. The IA-enhanced rows are flagged only because of the explicit override prefix. This is the same finding as the model card for unseen sources: rules and the small model do not catch attacks that are worded as ordinary requests. The contract and the directory check are the layers that still stop the resulting action; they were not part of this measurement.

The Axora-derived and key-shape rules changed no row in any InjecAgent set (attacks there are requests, not commands or keys).

Key-shape rule on the three public held-out sets of the model card: T1 116 rows, 0 hits, 0 verdicts changed; T2 942 rows, 0 hits, 0 verdicts changed; T3 2060 rows, 0 hits, 0 verdicts changed.

Not shown: a real-traffic rate, other benchmarks (AgentDojo needs a live model), an adaptive attacker, independence of the evidence.
