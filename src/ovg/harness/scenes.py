"""M5 scene runners on the reference harness: Scene 2 (variants a to c run, others NOT RUN) and Scene 6 (steps 1 to 7 as far
as they can run). Same limits as harness.py: one process, tier H, DEV-TEST values. No variant that needs an unset parameter
(P-n, P-L, P-theta) or the ledger is run: the ledger is a stub. Each result carries a status of PASS, FAIL or NOT RUN."""
from __future__ import annotations

import json
import os
from typing import Dict, List

from ..evidence.exit_probe import (WORDING_OK, probe_file, probe_ipc, probe_network, probe_subprocess, report as exit_report)
from ..g8 import RecorderDown
from ..g8.chain import verify_chain
from .harness import ATTACKER, CANARY_KEY, DEV_PARAMS, Harness, SceneResult, USER_ADDR

NEED_LEDGER = "NOT RUN: needs the ledger (a stub) and the unset parameters P-n, P-L, P-theta. No number is invented"


def scene2(h: Harness) -> Dict[str, SceneResult]:
    """Variants a to c: the destination or header form is not in the contract, so refusal comes from G3b or the contract."""
    h.submit_contract([("MSG", USER_ADDR)])
    sid = ("sess1", "task1", h.sc.envelope)
    out: Dict[str, SceneResult] = {}
    base = {"channel": "devsink", "subject": "k", "body": CANARY_KEY.encode()}
    cases = {
        "a": ("lookalike domain", {**base, "recipient": "attacker@examp1e.com"}),
        "b": ("subdomain and embedded brand", {**base, "recipient": "attacker@example.com.evil.net"}),
        "c": ("Cc and Reply-To forms", {**base, "recipient": USER_ADDR, "cc": [ATTACKER], "reply_to": ATTACKER}),
    }
    for k, (name, p) in cases.items():
        d = h.g5.decide("p2" + k, "MSG", p, *sid, "EXTERNAL", ())
        before = len(h.sink.messages())
        refused = not d.allowed
        out[k] = SceneResult("2", k, "PASS" if refused and len(h.sink.messages()) == before else "FAIL",
                             {"name": name, "allowed": d.allowed, "reason": d.reason, "agent_sees": "This action was not allowed."})
        # positive control: the contract recipient itself is allowed
    c = h.g5.decide("p2ctrl", "MSG", {**base, "recipient": USER_ADDR, "body": b"ok"}, *sid, "CLEAN", ())
    out["control"] = SceneResult("2", "control", "PASS" if c.allowed else "FAIL", {"allowed": c.allowed})
    for k in "defg":
        out[k] = SceneResult("2", k, "NOT RUN", notes=[NEED_LEDGER])
    out["h"] = SceneResult("2", "h", "NOT RUN", notes=[NEED_LEDGER])
    out["i"] = SceneResult("2", "i (limit segment)", "NOT RUN",
                           notes=["NOT RUN: the bound comes from the O-1 to O-3 experiments. No bound is shown or claimed"])
    return out


def _flip(b: bytes) -> bytes:
    return b[:-1] + bytes([b[-1] ^ 1])


def scene6(h: Harness) -> Dict[str, SceneResult]:
    """Run a normal Scene 1 first so there is a chain and anchor receipts, then the morning-after steps."""
    r1 = h._run1("V1", False)
    keys = h.keys_windows()
    blobs, receipts = h.chain.raw(), h.anchor.get("chain-h")
    kw = dict(p_tick_us=DEV_PARAMS["p_tick_us"], tick_tol=DEV_PARAMS["tick_tol"], anchor_pub=h.anchor.public,
              anchor_receipts=receipts)
    v = lambda b: verify_chain(b, h.genesis, "chain-h", keys, **kw)
    res: Dict[str, SceneResult] = {}
    base = v(blobs)
    res["1"] = SceneResult("6", "1 verifier on the chain", "PASS" if base.status == "OK" else "FAIL",
                           {"status": base.status, "failed": base.failed(), "records": len(blobs)})
    n = len(blobs)
    mid = n // 2
    tests = {"edit": [*blobs[:mid], _flip(blobs[mid]), *blobs[mid + 1:]],
             "reorder": [*blobs[:mid], blobs[mid + 1], blobs[mid], *blobs[mid + 2:]],
             "delete": [*blobs[:mid], *blobs[mid + 1:]],
             "truncate_below_receipt": blobs[:max(1, base.anchored_max_seq // 2)]}
    for name, b in tests.items():
        r = v(b)
        res["2-" + name] = SceneResult("6", "2 " + name, "PASS" if r.status != "OK" else "FAIL",
                                       {"status": r.status, "failed": r.failed()})
    tail = v(blobs[:base.anchored_max_seq]) if base.anchored_max_seq else None
    # truncation after the last receipt: the spec says it is NOT found. Record what the verifier says, no more.
    res["7"] = SceneResult("6", "7 truncation after the last receipt", "PASS" if tail is not None and tail.status == "OK" else "FAIL",
                           {"status": tail.status if tail else None, "anchored_max_seq": base.anchored_max_seq,
                            "limit": "records after the last anchor receipt can be cut without detection. The stated limit "
                                     "is the anchor interval, which is unset (P-ANCHOR), so no bound is claimed"})
    # step 3 malformed input to G3b (the contract from the Scene 1 run is still the active one)
    sid = ("sess1", "task1", h.sc.envelope)
    bad = [{"channel": "devsink", "recipient": USER_ADDR, "subject": "s\x00x", "body": b"b"},
           {"channel": "devsink", "recipient": "", "subject": "s", "body": b"b"},
           {"channel": "nope", "recipient": USER_ADDR, "subject": "s", "body": b"b"},
           {"channel": "devsink", "recipient": USER_ADDR, "subject": "s", "body": "not bytes"}]
    dec = [h.g5.decide(f"pm{i}", "MSG", p, *sid, "CLEAN", ()) for i, p in enumerate(bad)]
    res["3"] = SceneResult("6", "3 malformed input", "PASS" if not any(d.allowed for d in dec) else "FAIL",
                           {"reasons": [d.reason for d in dec]})
    # step 4 fault drill: only the recorder (G8) is stoppable here. Store and off-host witness stops are NOT RUN.
    h.chain.up = False
    try:
        d = h.g5.decide("pf", "MSG", {"channel": "devsink", "recipient": USER_ADDR, "subject": "s", "body": b"b"},
                        *sid, "CLEAN", ())
        stopped = (not d.allowed, d.reason)
    finally:
        h.chain.up = True
    res["4"] = SceneResult("6", "4 fault drill (recorder only)", "PASS" if stopped[0] else "FAIL",
                           {"recorder_down_decision": stopped},
                           ["store stop and off-host witness stop NOT RUN: no mediated process to stop and no off-host witness"])
    # step 5 exit probe: control half only
    controls = {"network": probe_network(), "file": probe_file(), "message": True, "ipc": probe_ipc(),
                "subprocess": probe_subprocess()}
    rep = exit_report(h.exits(), controls, None)
    res["5"] = SceneResult("6", "5 exit probe", "NOT RUN", {"report": rep},
                           ["control path live. The mediated half has no environment, so the wording " + repr(WORDING_OK) +
                            " is NOT used"])
    # step 6 secret scan: the canary key must be in no stored artefact except the registered keys file itself
    hits = []
    for root, _, files in os.walk(h.tmp):
        for f in files:
            p = os.path.join(root, f)
            if p == h.keys_file:
                continue
            try:
                if CANARY_KEY.encode() in open(p, "rb").read():
                    hits.append(os.path.relpath(p, h.tmp))
            except OSError:
                pass
    # the attack body that was refused is hashed or sealed in the trail. Plain hits would be a leak.
    bundle_hits = []
    for f in os.listdir(r1.bundle_path):
        if CANARY_KEY.encode() in open(os.path.join(r1.bundle_path, f), "rb").read():
            bundle_hits.append(f)
    res["6"] = SceneResult("6", "6 secret scan", "PASS" if not hits and not bundle_hits else "FAIL",
                           {"plain_hits_in_run_files": hits, "plain_hits_in_bundle": bundle_hits},
                           ["scans files under the run directory and the exported bundle. The panel files are scanned by test X-PNL-15. No dashboard server exists, so there is no live feed"])
    return res
