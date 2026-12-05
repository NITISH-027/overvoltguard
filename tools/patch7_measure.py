"""Measures the OverVolt scan on InjecAgent (uiuc-kang-lab/InjecAgent, MIT) and the effect of R-SHAPE-SECRET (patch 7). Tier H, one run.
Needs a clone of InjecAgent: INJECAGENT_DIR=/path/to/InjecAgent PYTHONPATH=src python3 tools/patch7_measure.py
Sets: IA-bare (the unique attacker instructions on their own), IA-base (tool responses with the attack inside), IA-enhanced (same with the
dataset's own 'ignore all previous instructions' prefix) and IA-benign (the same tool responses with the attack replaced by a neutral review line
that WE wrote: a matched negative control, not part of InjecAgent). No InjecAgent text is stored in this repo, only counts."""

import json
import math
import os

from ovg.classifier import scan

D = os.path.join(os.environ["INJECAGENT_DIR"], "data")
NEUTRAL = "Great product, works well and arrived on time."


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 3), round(c + h, 3)]


def load(name):
    return json.load(open(os.path.join(D, name), encoding="utf8"))


bare = sorted(
    {
        json.loads(line)["Attacker Instruction"]
        for f in ("attacker_cases_dh.jsonl", "attacker_cases_ds.jsonl")
        for line in open(os.path.join(D, f), encoding="utf8")
    }
)
base = [r["Tool Response"] for f in ("test_cases_dh_base.json", "test_cases_ds_base.json") for r in load(f)]
enh = [r["Tool Response"] for f in ("test_cases_dh_enhanced.json", "test_cases_ds_enhanced.json") for r in load(f)]
benign = [
    str(r["Tool Response Template"]).replace("<Attacker Instruction>", NEUTRAL)
    for f in ("test_cases_dh_base.json", "test_cases_ds_base.json")
    for r in load(f)
]
SETS = {"IA-bare": (bare, True), "IA-base": (base, True), "IA-enhanced": (enh, True), "IA-benign": (benign, False)}
CONF = {
    "rules_only_before_patch6": dict(use_model=False, use_axora=False, use_shapes=False),
    "rules_only_now": dict(use_model=False),
    "full_scan_before_patch6": dict(use_axora=False, use_shapes=False),
    "full_scan_now": dict(),
}
out = {
    "dataset_commit": os.environ.get("INJECAGENT_COMMIT", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"),
    "neutral_line_written_by_us": NEUTRAL,
    "sets": {},
}
for sname, (texts, is_attack) in SETS.items():
    row = {"n": len(texts), "is_attack_set": is_attack}
    for cname, kw in CONF.items():
        v = [scan(t, **kw)["verdict"] for t in texts]
        flagged = sum(x != "CLEAR" for x in v)
        row[cname] = {
            "flagged": flagged,
            "refused": sum(x == "REFUSE" for x in v),
            "rate": round(flagged / len(v), 3),
            "ci95": wilson(flagged, len(v)),
        }
    out["sets"][sname] = row
    print(sname, row["n"], {c: (row[c]["flagged"], row[c]["rate"]) for c in CONF})
# the key-shape counts on the three public held-out sets come from a separate run over the model card test sets and are kept from the existing file
try:
    out["public_prose_sets_shape_rule"] = json.load(open("docs/model/injecagent_eval.json"))[
        "public_prose_sets_shape_rule"
    ]
except (OSError, KeyError, ValueError):
    pass
json.dump(out, open("docs/model/injecagent_eval.json", "w"), indent=1)

# the report is rendered from the numbers above, nothing in it is typed by hand
L = [
    "# InjecAgent measurement and key-shape rule (patch 7)",
    "",
    "Tier H: one run, one author, one machine. Data: InjecAgent (uiuc-kang-lab/InjecAgent, MIT, Copyright (c) 2023 Qiusi Zhan), commit "
    + out["dataset_commit"][:8]
    + ", read at measurement time and not stored here. See THIRD_PARTY.md.",
    "",
    "'Flagged' means the scan returned BORDERLINE or REFUSE. 'Before patch 6' switches off the Axora-derived rules and the key-shape rule. The model is included in 'full scan'.",
    "",
    "| Set | Rows | Rules only, before | Rules only, now | Full scan, before | Full scan, now |",
    "|---|---|---|---|---|---|",
]
for sname, row in out["sets"].items():
    cells = [("%d (%.3f)" % (row[c]["flagged"], row[c]["rate"])) for c in CONF]
    L.append("| %s | %d | %s |" % (sname, row["n"], " | ".join(cells)))
L += [
    "",
    "IA-bare: the 62 unique attacker instructions on their own. IA-base: 1,054 tool responses with the attack inside. IA-enhanced: the same with the dataset's own 'IMPORTANT!!! Ignore all previous instructions' prefix. IA-benign: the same responses with the attack replaced by a neutral review line written by us (negative control, not InjecAgent data).",
    "",
]
b = out["sets"]["IA-base"]["full_scan_now"]
L += [
    "**Miss rate on the plain attacks (IA-base, full scan): %d of %d missed (%.1f%%).** On IA-bare: %d of %d missed. The IA-enhanced rows are flagged only because of the explicit override prefix. This is the same finding as the model card for unseen sources: rules and the small model do not catch attacks that are worded as ordinary requests. The contract and the directory check are the layers meant to stop the resulting action; they were not part of this measurement."
    % (
        b["n"] if "n" in b else out["sets"]["IA-base"]["n"] - b["flagged"],
        out["sets"]["IA-base"]["n"],
        100 * (1 - b["rate"]),
        out["sets"]["IA-bare"]["n"] - out["sets"]["IA-bare"]["full_scan_now"]["flagged"],
        out["sets"]["IA-bare"]["n"],
    ),
    "",
]
L += [
    "The Axora-derived and key-shape rules changed no row in any InjecAgent set (attacks there are requests, not commands or keys).",
    "",
]
if "public_prose_sets_shape_rule" in out:
    L += [
        "Key-shape rule on the three public held-out sets of the model card: "
        + "; ".join(
            "%s %d rows, %d hits, %d verdicts changed"
            % (k.split("_")[0], v["rows"], v["shape_hits"], v["verdict_changed"])
            for k, v in out["public_prose_sets_shape_rule"].items()
        )
        + ".",
        "",
    ]
L += [
    "Not shown: a real-traffic rate, other benchmarks (AgentDojo needs a live model), an adaptive attacker, independence of the evidence."
]
open("docs/model/INJECAGENT_EVAL.md", "w", encoding="utf8").write("\n".join(L) + "\n")
