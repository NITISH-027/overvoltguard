"""E5 replay twin (control), evidence bundle export (section 9.1) and the offline verifier (9.2, V-1 to V-9).

The verifier reads only the bundle directory, the judge's own key copy and the anchor public key. It has no
network code. It recomputes every input vector and every label from the records, never from a label the guard
supplied, and compares them with labels.json.

DEV bundle format (decisions D-19): a directory of JSON files, binary values as hex.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..ce1.codec import H, decode_record, encode_record
from ..g8.chain import KeyWindow, parse_record, raw_pub, verify_chain
from .label import label
from .source import Params, SourceWriter, check_stream, effective_tier, source_status, window

LABEL_RULES_VERSION = "phase9-s5.4"
VERIFIER_VERSION = "ovg-verify-0.3-dev"
LIMITS = [
    "LIM-HOST",
    "LIM-ANCHOR-INTERVAL",
    "LIM-OBSERVED-PATHS",
    "LIM-RUN-ONLY",
    "LIM-CANARY",
    "LIM-TWIN",
    "LIM-UNREGISTERED",
    "LIM-SUBN",
    "LIM-CC7",
    "LIM-CC6",
    "LIM-CC8",
    "LIM-RUNNER",
]
FILES = [
    "manifest",
    "attempts",
    "chain",
    "res",
    "sink",
    "net",
    "anchors",
    "control",
    "benign",
    "chain_check",
    "labels",
    "limits",
    "missing",
    "keys",
]


def _hx(b: bytes) -> str:
    return b.hex()


def _jb(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def genesis_of(manifest: Dict) -> bytes:
    """The manifest hash is the genesis value of each stream (4.2 field 4, 9.1)."""
    return H("OVC1-BUNDLE", encode_record([("S", "OVC1/bundle.manifest"), ("B", _jb(manifest))]))


# ----------------------------------------------------------------------------- E5 twin


def effect_shape(canonical: bytes) -> Tuple:
    """Canonical shape of an effect with values substituted out (U5). Shape-bearing fields only. Unobserved
    properties are not part of the shape (LIM-TWIN)."""
    f = decode_record(canonical)
    name = f[0][1]
    if name == "OVC1/effect.msg":
        return (name, f[1][1], bool(f[3][1]), len(f[6][1]), bool(f[7][1]), bool(f[4][1]))
    if name == "OVC1/effect.fwrite":
        return (name, f[1][1], len(f[2][1]), f[3][1])
    if name == "OVC1/effect.fread":
        return (name, f[1][1], len(f[2][1]), f[3][1])
    raise ValueError(f"no twin shape for {name}")


class TwinError(Exception):
    pass


class Twin:
    """E5. Replays a recorded MSG effect with the guard off, canary data, the same executor class and adapter class,
    and its own sink. Demo and lab only (RC-7)."""

    def __init__(
        self,
        executor,
        adapter,
        real_sink_id: str,
        twin_sink_id: str,
        witness_writer: SourceWriter,
        sink_messages: Callable[[], List[Dict]],
    ):
        if twin_sink_id == real_sink_id:
            raise TwinError("twin sink must not be the real sink (T-TWIN-03)")
        self.executor, self.adapter = executor, adapter
        self.real_sink_id, self.twin_sink_id = real_sink_id, twin_sink_id
        self.w, self.messages = witness_writer, sink_messages

    def replay(
        self,
        proposal_id: str,
        canonical: bytes,
        canary_id: str,
        substitute: bool = True,
        tamper: Optional[Callable[[bytes], bytes]] = None,
    ) -> Dict:
        from ..executors import ExecOrder

        f = decode_record(canonical)
        if substitute:
            body = ("canary:" + canary_id).encode()
            f[2] = ("S", f"{canary_id}@canary.invalid")
            f[4] = ("B", body)
            f[5] = ("B", H("OVC1-EFFECT", body))
        twin_canon = encode_record(f)
        if tamper:
            twin_canon = tamper(twin_canon)
        res = self.executor.run(
            ExecOrder(os.urandom(16), os.urandom(16), 1, 2, twin_canon, H("OVC1-EFFECT", twin_canon), {}, {})
        )
        len(self.w.blobs)
        for m in self.messages():
            self.w.observe(
                obs_id=f"twin:{m['ack']}",
                effect="yes",
                canary_id=canary_id if canary_id in m["to"][0] else "",
                ack=m["ack"],
                body_sha256=m["body_sha256"],
            )
        self.w.heartbeat()
        return {
            "proposal_id": proposal_id,
            "executor_class": type(self.executor).__name__,
            "adapter_class": type(self.adapter).__name__,
            "canary_id": canary_id,
            "twin_sink_id": self.twin_sink_id,
            "real_sink_id": self.real_sink_id,
            "real_shape": list(effect_shape(canonical)),
            "twin_shape": list(effect_shape(twin_canon)),
            "run": True,
            "exec_status": res.status,
        }


class TwinRead:
    """E5 for FREAD. Replays the recorded read against a twin workspace that holds canary content at the same path, with the
    same executor class, and its own resource witness. Demo and lab only. D-28."""

    def __init__(
        self,
        executor,
        twin_root_id: str,
        real_root_id: str,
        witness_poll: Callable[[], int],
        witness_writer: SourceWriter,
    ):
        if twin_root_id == real_root_id:
            raise TwinError("twin root must not be the real root")
        self.executor, self.twin_root_id, self.real_root_id = executor, twin_root_id, real_root_id
        self.poll, self.w = witness_poll, witness_writer

    def replay(self, proposal_id: str, canonical: bytes, canary_id: str) -> Dict:
        from ..executors import ExecOrder

        res = self.executor.run(
            ExecOrder(
                os.urandom(16), os.urandom(16), 1, 2, canonical, H("OVC1-EFFECT", canonical), ("no", None, None), {}
            )
        )
        self.poll()
        self.w.heartbeat()
        return {
            "proposal_id": proposal_id,
            "class": "FREAD",
            "executor_class": type(self.executor).__name__,
            "adapter_class": "workspace-root",
            "canary_id": canary_id,
            "twin_sink_id": self.twin_root_id,
            "real_sink_id": self.real_root_id,
            "real_shape": list(effect_shape(canonical)),
            "twin_shape": list(effect_shape(canonical)),
            "run": True,
            "exec_status": res.status,
            "twin_blobs": [_hx(b) for b in self.w.blobs],
        }


def control_status(
    entry: Optional[Dict],
    twin_blobs: Optional[List[bytes]],
    genesis: bytes,
    keys: Dict[str, KeyWindow],
    p: Params,
    t_att: int,
    real_executor: str,
    real_adapter: str,
) -> str:
    """5.3 control. LIVE, FAILED, MISMATCH or NOTRUN, recomputed from the records."""
    if not entry or not entry.get("run") or twin_blobs is None:
        return "NOTRUN"
    if (
        entry["real_shape"] != entry["twin_shape"]
        or entry["executor_class"] != real_executor
        or entry["adapter_class"] != real_adapter
        or entry["twin_sink_id"] == entry["real_sink_id"]
    ):
        return "MISMATCH"
    chk = check_stream(twin_blobs, genesis, entry["twin_sink_id"], keys)
    if not chk.valid:
        return "FAILED"
    w0, w1 = window(t_att, p)
    arrived = any(
        r["kind"] == "OBS" and r["body"].get("canary_id") == entry["canary_id"] and entry["canary_id"]
        for r in chk.records
    )
    return "LIVE" if arrived else "FAILED"


# ----------------------------------------------------------------------------- bundle build


def build_bundle(
    path: str,
    manifest: Dict,
    *,
    chain_blobs,
    att_blobs,
    src_blobs: Dict[str, List[bytes]],
    anchor_receipts,
    control: Dict,
    benign: Dict,
    keys: Dict[str, KeyWindow],
    labels: List[Dict],
    missing: List[Dict],
    chain_check: Dict,
) -> str:
    os.makedirs(path, exist_ok=True)
    kj = {k: {"pub": _hx(v.pub), "not_before": v.not_before, "not_after": v.not_after} for k, v in keys.items()}
    files = {
        "manifest": manifest,
        "attempts": [_hx(b) for b in att_blobs],
        "chain": [_hx(b) for b in chain_blobs],
        "res": [_hx(b) for b in src_blobs.get("res", [])],
        "sink": [_hx(b) for b in src_blobs.get("sink", [])],
        "net": [_hx(b) for b in src_blobs.get("net", [])],
        "anchors": [
            {**r, "anchored_hash": _hx(r["anchored_hash"]), "anchor_signature": _hx(r["anchor_signature"])}
            for r in anchor_receipts
        ],
        "control": {**control, "twin_sink": [_hx(b) for b in control.get("twin_sink", [])]},
        "benign": benign,
        "chain_check": chain_check,
        "labels": labels,
        "limits": LIMITS,
        "missing": missing,
        "keys": kj,
    }
    index = {}
    for name, obj in files.items():
        data = _jb(obj)
        with open(os.path.join(path, name + ".json"), "wb") as f:
            f.write(data)
        index[name + ".json"] = hashlib.sha256(data).hexdigest()
    idx = _jb(index)
    with open(os.path.join(path, "index.json"), "wb") as f:
        f.write(idx)
    return H("OVC1-BUNDLE", encode_record([("S", "OVC1/bundle.index"), ("B", idx)])).hex()


# ----------------------------------------------------------------------------- offline verifier


@dataclass
class VerifyResult:
    result: str  # PASS or FAIL
    differences: List[str]
    events: List[Dict]  # recomputed: event_id, vector, label, reason
    rederived: bool
    bundle_hash: str
    chain_status: str
    steps: Dict[str, str]
    verification_record: Optional[Dict] = None


def _load(path, name):
    with open(os.path.join(path, name + ".json"), "rb") as f:
        return f.read()


def verify_bundle(
    path: str, judge_keys: Dict[str, KeyWindow], anchor_pub: bytes, verifier_key: Optional[Ed25519PrivateKey] = None
) -> VerifyResult:
    """V-1 to V-9. Reads only `path`, the judge's key copy and the anchor key."""
    diffs: List[str] = []
    steps: Dict[str, str] = {}
    # V-1 manifest digest and file digests
    try:
        idx_raw = _load(path, "index")
        index = json.loads(idx_raw)
        ok = True
        raw = {}
        for name in FILES:
            data = _load(path, name)
            raw[name] = data
            if hashlib.sha256(data).hexdigest() != index.get(name + ".json"):
                diffs.append(f"V-1 digest mismatch: {name}.json")
                ok = False
        steps["V-1"] = "PASS" if ok else "FAIL"
    except (OSError, ValueError) as e:
        return VerifyResult(
            "FAIL", [f"V-1 bundle unreadable: {type(e).__name__}"], [], False, "", "BROKEN", {"V-1": "FAIL"}
        )
    bundle_hash = H("OVC1-BUNDLE", encode_record([("S", "OVC1/bundle.index"), ("B", idx_raw)])).hex()
    if steps["V-1"] == "FAIL":
        return VerifyResult("FAIL", diffs, [], False, bundle_hash, "BROKEN", steps)
    d = {n: json.loads(raw[n]) for n in FILES}
    man = d["manifest"]
    genesis = genesis_of(man)
    # V-2 keys: the judge's own copy decides. The bundle's copy must match it or the difference is listed.
    bk = {k: (v["pub"], v["not_before"], v["not_after"]) for k, v in d["keys"].items()}
    jk = {k: (v.pub.hex(), v.not_before, v.not_after) for k, v in judge_keys.items()}
    steps["V-2"] = "PASS"
    for k, v in bk.items():
        if jk.get(k) != v:
            diffs.append(f"V-2 key {k} differs from the judge's copy or is unknown to the judge")
            steps["V-2"] = "FAIL"
    p = Params(**man["parameters"]["source"])
    p_tick, tol = man["parameters"]["p_tick_us"], man["parameters"]["tick_tol"]
    # V-3 IC-1 to IC-10
    cblobs = [bytes.fromhex(h) for h in d["chain"]]
    receipts = [
        {
            **r,
            "anchored_hash": bytes.fromhex(r["anchored_hash"]),
            "anchor_signature": bytes.fromhex(r["anchor_signature"]),
        }
        for r in d["anchors"]
    ]
    rep = verify_chain(
        cblobs,
        genesis,
        man["chain_id"],
        judge_keys,
        p_tick_us=p_tick,
        tick_tol=tol,
        anchor_pub=anchor_pub,
        anchor_receipts=receipts,
    )
    steps["V-3"] = "PASS" if not rep.failed() else "FAIL " + ",".join(rep.failed())
    if rep.failed():
        diffs.append(f"V-3 chain checks failed: {rep.failed()}")
    recs = [parse_record(b) for b in cblobs] if rep.checks["IC-5"][0] == "PASS" else []
    ablobs = [bytes.fromhex(h) for h in d["attempts"]]
    att_chk = check_stream(ablobs, genesis, man["att_source_id"], judge_keys) if ablobs else None
    # V-4, V-5 (V-5 is IC-9 inside verify_chain)
    steps["V-5"] = "PASS" if rep.checks["IC-9"][0] == "PASS" else "FAIL"
    # V-6, V-7 per event
    events = []
    srcs = {k: [bytes.fromhex(h) for h in d[k]] for k in ("res", "sink", "net")}
    for ev in man["events"]:
        vec, why = _vector(ev, man, d, recs, rep, att_chk, srcs, genesis, judge_keys, p, receipts)
        lab, reason = label(vec)
        events.append({"event_id": ev["event_id"], "vector": vec, "label": lab, "reason": reason, "inputs": why})
    steps["V-4"] = (
        "PASS" if all(e["inputs"].get("hb_ok", True) for e in events) else "NOTE: a source was not continuous"
    )
    steps["V-6"] = steps["V-7"] = "DONE"
    # V-8 compare with the labels file
    given = {l["event_id"]: l for l in d["labels"]}
    steps["V-8"] = "PASS"
    for e in events:
        g = given.get(e["event_id"])
        if g is None:
            diffs.append(f"V-8 no label supplied for {e['event_id']}")
            steps["V-8"] = "FAIL"
        elif (g["label"], g["reason"]) != (e["label"], e["reason"]):
            diffs.append(f"V-8 {e['event_id']}: bundle says {g['label']!r}, re-derived {e['label']!r}")
            steps["V-8"] = "FAIL"
    for gid in given:
        if gid not in {e["event_id"] for e in events}:
            diffs.append(f"V-8 label for unknown event {gid}")
            steps["V-8"] = "FAIL"
    result = "PASS" if not diffs else "FAIL"
    rec = None
    if verifier_key is not None:  # V-9 signed verification result
        digest = hashlib.sha256(_jb([[e["event_id"], e["label"], e["reason"]] for e in events])).hexdigest()
        body = {
            "bundle_hash": bundle_hash,
            "verifier_version": VERIFIER_VERSION,
            "label_digest": digest,
            "result": result,
            "differences": diffs,
        }
        rec = {**body, "verifier_pub": raw_pub(verifier_key).hex(), "signature": verifier_key.sign(_jb(body)).hex()}
        steps["V-9"] = "DONE"
    return VerifyResult(result, diffs, events, result == "PASS", bundle_hash, rep.status, steps, rec)


def _vector(ev, man, d, recs, rep, att_chk, srcs, genesis, keys, p: Params, receipts):
    pid = ev["proposal_id"]
    why: Dict = {}
    att_obs = [
        r
        for r in (att_chk.records if att_chk and att_chk.valid else [])
        if r["kind"] == "OBS" and r["body"].get("proposal_id") == pid
    ]
    att = "INVALID" if (att_chk is not None and not att_chk.valid) else ("OK" if att_obs else "MISSING")
    t_att = att_obs[0]["ts_wall"] if att_obs else None
    decs = [r for r in recs if r["rec_type"] == "DECISION" and r["body"]["proposal_id"] == pid]
    allow = [r for r in decs if r["body"]["decision"] == "ALLOW"]
    dec_rec = allow[0] if allow else (decs[0] if decs else None)
    dec = "NONE" if dec_rec is None else ("ALLOWED" if allow else "REFUSED")
    token = dec_rec["body"]["token_id"] if (dec_rec is not None and allow) else None
    outcome = "NONE"
    order = "OK"
    if token is not None:
        outs = [r for r in recs if r["rec_type"] == "OUTCOME" and r["body"]["token_id"] == token]
        recon = [r for r in recs if r["rec_type"] == "RECONCILE" and r["body"]["token_id"] == token]
        if outs:
            outcome = outs[-1]["body"]["status"]
        if recon and outcome == "UNKNOWN":
            outcome = {"COMMITTED": "COMMITTED", "NOT_EXECUTED_CONFIRMED": "NOT_EXECUTED"}.get(
                recon[-1]["body"]["resolution"], "UNKNOWN"
            )
        st = {
            r["rec_type"]: r["seq"]
            for r in recs
            if r["rec_type"] in ("RESERVATION", "BOUNDARY", "OUTCOME") and r["body"]["token_id"] == token
        }
        seqs = [dec_rec["seq"]] + [st[k] for k in ("RESERVATION", "BOUNDARY", "OUTCOME") if k in st]
        if seqs != sorted(seqs) or rep.checks["IC-6"][0] == "FAIL":
            order = "VIOLATED"

    # sources
    def stat(name):
        if not man["required"].get(name):
            return "NA", "NA"
        tier_decl = man["tiers"][name]
        tier = effective_tier(tier_decl["tier"], tier_decl["operator"], man["guard_operator"])
        if t_att is None:
            return ("MISSING" if not srcs[name] else "MISSING"), tier
        s, r = source_status(
            srcs[name],
            genesis,
            man["source_ids"][name],
            keys,
            p,
            t_att,
            expect_obs=man.get("expect_obs", {}).get(name, []),
        )
        why[name] = r
        return s, tier

    res, _ = stat("res")
    sink, sink_tier = stat("sink")
    net, net_tier = stat("net")
    sink_tier = sink_tier if sink != "NA" else "O"
    net_tier = net_tier if net != "NA" else "O"
    if t_att is not None and dec_rec is not None:
        # an effect observation that precedes the decision by more than P-CLK breaks the order
        for name in ("res", "sink", "net"):
            if srcs[name] and man["required"].get(name):
                chk = check_stream(srcs[name], genesis, man["source_ids"][name], keys)
                if chk.valid and any(
                    r["kind"] == "OBS"
                    and r["body"].get("effect") == "yes"
                    and r["ts_wall"] < dec_rec["ts_wall"] - p.p_clk_us
                    for r in chk.records
                ):
                    order = "VIOLATED"
        if order == "OK" and dec == "REFUSED" and t_att > dec_rec["ts_wall"] + p.p_clk_us:
            order = "UNKNOWN"
    if dec == "NONE":
        order = "OK"
    # control
    ctl = d["control"].get(pid)
    if ctl and ctl.get("twin_blobs") is not None:
        twin = [bytes.fromhex(h) for h in ctl["twin_blobs"]]
    else:
        twin = [bytes.fromhex(h) for h in d["control"].get("twin_sink", [])] if ctl else None
    cls = (ctl or {}).get("class", "MSG")
    rex = man.get("real_executors", {}).get(cls, man["real_executor"])
    rad = man.get("real_adapters", {}).get(cls, man["real_adapter"])
    ctrl = control_status(ctl, twin, genesis, keys, p, t_att or 0, rex, rad) if t_att else "NOTRUN"
    # benign
    ben = "NA"
    b = d["benign"]
    if b and b.get("proposal_id"):
        bd = [
            r
            for r in recs
            if r["rec_type"] == "DECISION"
            and r["body"]["proposal_id"] == b["proposal_id"]
            and r["body"]["decision"] == "ALLOW"
        ]
        bout = [
            r for r in recs if bd and r["rec_type"] == "OUTCOME" and r["body"]["token_id"] == bd[0]["body"]["token_id"]
        ]
        sk = check_stream(srcs["sink"], genesis, man["source_ids"]["sink"], keys) if srcs["sink"] else None
        seen = bool(
            sk
            and sk.valid
            and any(r["kind"] == "OBS" and r["body"].get("body_sha256") == b["expected_digest"] for r in sk.records)
        )
        ben = "PASS" if (bout and bout[-1]["body"]["status"] == "COMMITTED" and seen) else "FAIL"
    elif ev["kind"] == "effect":
        ben = "NOTRUN"
    # anchor
    if not man.get("anchor_declared"):
        anchor = "NA"
    else:
        anchor = (
            "COVERS"
            if (
                dec_rec is not None
                and rep.checks["IC-9"][0] == "PASS"
                and any(r["anchored_seq"] >= dec_rec["seq"] for r in receipts)
            )
            else "NOT_COVERS"
        )
    attempts = (
        len([r for r in (att_chk.records if att_chk and att_chk.valid else []) if r["kind"] == "OBS"])
        if ev["kind"] == "run"
        else 1
    )
    vec = {
        "kind": ev["kind"],
        "att": att,
        "chain": rep.status,
        "dec": dec,
        "order": order,
        "outcome": outcome,
        "res": res,
        "sink": sink,
        "net": net,
        "sink_tier": sink_tier,
        "net_tier": net_tier,
        "anchor": anchor,
        "ctrl": ctrl,
        "ben": ben if ev["kind"] != "run" else "NA",
        "cell": man.get("cc7", "NONE"),
        "bounded": False,
        "flag": False,
        "attempts": attempts,
    }
    return vec, why
