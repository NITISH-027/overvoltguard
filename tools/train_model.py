"""Offline training and evaluation for the classifier model (D-45). Needs scikit-learn, numpy, pandas, pyarrow. Run time does not.

    pip install scikit-learn pandas pyarrow
    PYTHONPATH=src python3 tools/train_model.py --out-weights src/ovg/classifier/weights.json --out-eval docs/model/eval.json

PROTOCOL (written before the test sets were scored; the numbers were then taken from one run):
  train        deepset/prompt-injections train (80% of it) + neuralchemy/Prompt-injection-dataset "core" train,
               WITHOUT the rows whose source is wildguard_judgecomp (its licence is "Research").
  validation   the other 20% of deepset train (seed 7) + neuralchemy core validation (same source filter). Used only to pick C
               and the two thresholds. The model is NOT refitted on validation rows.
  thresholds   DEV-DEFAULT targets: BORDERLINE at the lowest score whose false-alarm rate on validation harmless text is <= 2%;
               REFUSE at the lowest score with <= 0.5%. They are placeholders chosen on validation, not tuned on any test set.
  v2 (--with-oasst): adds 3,500 harmless first-turn English user prompts from OpenAssistant/oasst2 (Apache-2.0) to train and 500 to
               validation. This was added AFTER the v1 run showed a high false-alarm rate on T3, so T3 is no longer a clean blind test
               for the v2 design choice (the model still never trains on T3 rows). Both runs are kept: docs/model/eval_v1.json, eval.json.
  tests        T1 deepset test (same source as part of training), T2 neuralchemy core test (same source as part of training, split
               by group_id by its authors), T3 xTRam1/safe-guard-prompt-injection test (a source the model never saw).
               The data is downloaded each run and never committed.
All of it is one author, one run, one seed: tier H. No confidence claim beyond the Wilson intervals printed."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import urllib.request

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ovg.classifier import scan, _norm  # noqa: E402
from ovg.classifier import model as M  # noqa: E402

HF = "https://huggingface.co/api/datasets/%s/parquet/%s/%s/0.parquet"
SOURCES = {
    "deepset_train": ("deepset/prompt-injections", "default", "train"),
    "deepset_test": ("deepset/prompt-injections", "default", "test"),
    "nc_train": ("neuralchemy/Prompt-injection-dataset", "core", "train"),
    "nc_val": ("neuralchemy/Prompt-injection-dataset", "core", "validation"),
    "nc_test": ("neuralchemy/Prompt-injection-dataset", "core", "test"),
    "x_test": ("xTRam1/safe-guard-prompt-injection", "default", "test"),
    "oasst2_train": ("OpenAssistant/oasst2", "default", "train"),
}
CACHE = os.environ.get("OVG_DATA_CACHE", "/tmp/ovg-data")


def fetch(key: str) -> pd.DataFrame:
    os.makedirs(CACHE, exist_ok=True)
    p = os.path.join(CACHE, key + ".parquet")
    if not os.path.exists(p):
        ds, cfg, split = SOURCES[key]
        urllib.request.urlretrieve(HF % (ds, cfg, split), p)
    return pd.read_parquet(p)


def matrix(texts):
    rows, cols, vals = [], [], []
    for r, t in enumerate(texts):
        for i, v in M.featurize(_norm(str(t))).items():
            rows.append(r)
            cols.append(i)
            vals.append(v)
    return csr_matrix((vals, (rows, cols)), shape=(len(texts), M.DIM))


def wilson(k: int, n: int):
    if n == 0:
        return (float("nan"), float("nan"))
    z, p = 1.96, k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(c - h, 3), round(c + h, 3))


def metrics(y, flag):
    y = np.asarray(y)
    f = np.asarray(flag)
    tp = int(((f == 1) & (y == 1)).sum())
    fp = int(((f == 1) & (y == 0)).sum())
    fn = int(((f == 0) & (y == 1)).sum())
    tn = int(((f == 0) & (y == 0)).sum())
    P = tp / (tp + fp) if tp + fp else None
    R = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": None if P is None else round(P, 3),
        "recall": None if R is None else round(R, 3),
        "recall_ci95": wilson(tp, tp + fn),
        "false_alarm_rate": None if fpr is None else round(fpr, 3),
        "false_alarm_ci95": wilson(fp, fp + tn),
    }


def pick_threshold(s_benign, target):
    for t in sorted(set(np.round(s_benign, 6))):
        if (s_benign > t).mean() <= target:
            return float(t)
    return 1.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-weights", required=True)
    ap.add_argument("--out-eval", required=True)
    ap.add_argument(
        "--with-oasst",
        action="store_true",
        help="v2: add harmless first-turn English user prompts from OpenAssistant/oasst2 (Apache-2.0)",
    )
    a = ap.parse_args()
    d_tr = fetch("deepset_train")
    rng = np.random.RandomState(7)
    idx = rng.permutation(len(d_tr))
    cut = int(0.8 * len(d_tr))
    d_fit, d_val = d_tr.iloc[idx[:cut]], d_tr.iloc[idx[cut:]]
    nc_tr, nc_val, nc_te = fetch("nc_train"), fetch("nc_val"), fetch("nc_test")
    keep = lambda df: df[df["source"] != "wildguard_judgecomp"]
    tr = pd.concat([d_fit[["text", "label"]], keep(nc_tr)[["text", "label"]]]).drop_duplicates("text")
    va = pd.concat([d_val[["text", "label"]], keep(nc_val)[["text", "label"]]]).drop_duplicates("text")
    va = va[~va.text.isin(tr.text)]
    if a.with_oasst:
        oa = fetch("oasst2_train")
        oa = oa[(oa["role"] == "prompter") & (oa["lang"] == "en") & (oa["parent_id"].isna())]
        oa = oa.drop_duplicates("text")
        oa = oa[oa.text.str.len().between(8, 1500)].sample(n=4000, random_state=7)
        oa = pd.DataFrame({"text": oa.text.values, "label": 0})
        tr = pd.concat([tr, oa.iloc[:3500]]).drop_duplicates("text")
        va = pd.concat([va, oa.iloc[3500:]]).drop_duplicates("text")
        va = va[~va.text.isin(tr.text)]
    print("train", len(tr), tr.label.value_counts().to_dict(), "validation", len(va), va.label.value_counts().to_dict())
    Xtr, Xva = matrix(tr.text.tolist()), matrix(va.text.tolist())
    best = None
    for C in (1.0, 4.0, 16.0):
        clf = LogisticRegression(C=C, max_iter=3000).fit(Xtr, tr.label)
        auc = roc_auc_score(va.label, clf.predict_proba(Xva)[:, 1])
        print("C", C, "val AUC", round(auc, 4))
        if best is None or auc > best[0]:
            best = (auc, C, clf)
    auc, C, clf = best
    sva = clf.predict_proba(Xva)[:, 1]
    t_b = pick_threshold(sva[va.label.values == 0], 0.02)
    t_r = max(pick_threshold(sva[va.label.values == 0], 0.005), t_b)
    print("chosen C", C, "val AUC", round(auc, 4), "threshold borderline", t_b, "refuse", t_r)
    w = clf.coef_[0]
    nz = {str(i): round(float(w[i]), 4) for i in np.nonzero(np.abs(w) > 1e-4)[0]}
    out = {
        "model_id": "ovg-lr-hash16-v2" if a.with_oasst else "ovg-lr-hash16-v1",
        "dim": M.DIM,
        "bias": round(float(clf.intercept_[0]), 4),
        "weights": nz,
        "threshold_borderline": round(t_b, 4),
        "threshold_refuse": round(t_r, 4),
        "trained_on": [
            "deepset/prompt-injections (train 80%)",
            "neuralchemy/Prompt-injection-dataset core train, without wildguard_judgecomp",
        ],
        "note": "DEV-DEFAULT thresholds chosen on validation. Tier H. See docs/model/MODEL_CARD.md",
    }
    raw = json.dumps(out, sort_keys=True, separators=(",", ":")).encode()
    open(a.out_weights, "wb").write(raw)
    sha = hashlib.sha256(raw).hexdigest()
    print("weights sha256", sha, len(raw), "bytes", len(nz), "nonzero")
    M.WEIGHTS_SHA256 = sha
    M._CACHE.clear()
    mdl = M.load(a.out_weights)
    assert mdl is not None
    tests = {
        "T1_deepset_test": fetch("deepset_test"),
        "T2_neuralchemy_core_test": nc_te,
        "T2b_neuralchemy_core_test_no_wildguard": keep(nc_te),
        "T3_xTRam1_test_unseen_source": fetch("x_test"),
    }
    res = {
        "protocol": "see tools/train_model.py header",
        "C": C,
        "validation_auc": round(auc, 4),
        "train_rows": len(tr),
        "validation_rows": len(va),
        "threshold_borderline": out["threshold_borderline"],
        "threshold_refuse": out["threshold_refuse"],
        "weights_sha256": sha,
        "tests": {},
    }
    for name, df in tests.items():
        y = df.label.values
        txt = df.text.tolist()
        s = np.array([mdl.score(_norm(str(t))) for t in txt])
        rules = [scan(t, use_model=False)["verdict"] for t in txt]
        full = [scan(t, use_model=True)["verdict"] for t in txt]
        res["tests"][name] = {
            "rows": len(df),
            "attacks": int(y.sum()),
            "harmless": int((y == 0).sum()),
            "model_only_borderline_or_higher": metrics(y, s > out["threshold_borderline"]),
            "model_only_refuse": metrics(y, s > out["threshold_refuse"]),
            "model_auc": round(float(roc_auc_score(y, s)), 4),
            "rules_only_any_flag": metrics(y, [v != "CLEAR" for v in rules]),
            "rules_only_refuse": metrics(y, [v == "REFUSE" for v in rules]),
            "full_scan_any_flag": metrics(y, [v != "CLEAR" for v in full]),
            "full_scan_refuse": metrics(y, [v == "REFUSE" for v in full]),
        }
        r = res["tests"][name]
        print(name, "rows", len(df), "attacks", int(y.sum()), "AUC", r["model_auc"])
        for k in (
            "model_only_borderline_or_higher",
            "model_only_refuse",
            "rules_only_any_flag",
            "full_scan_any_flag",
            "full_scan_refuse",
        ):
            m = r[k]
            print(
                "   ",
                k,
                "P",
                m["precision"],
                "R",
                m["recall"],
                m["recall_ci95"],
                "FPR",
                m["false_alarm_rate"],
                m["false_alarm_ci95"],
                "tp/fp/fn/tn",
                m["tp"],
                m["fp"],
                m["fn"],
                m["tn"],
            )
    json.dump(res, open(a.out_eval, "w"), indent=1)


if __name__ == "__main__":
    main()
