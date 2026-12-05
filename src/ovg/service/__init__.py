"""Persistent guard service (spec 17.2). The service process holds the keys, the chain and the ledger. The CLI is a client:
it holds no key, makes no decision, and sends one JSON request per operation over a Unix socket. Every operation writes a
chain record, including refused ones (a REFUSED operation writes POLICY_CHANGE state REFUSED).
Limits (D-30): DEV keys generated in the state directory (mode 0600, same Unix user), no second device, no custodian, no
notice channel, anchor is an in-memory double that is lost on restart, G2v keys live only in the running service. Same author,
tier H. The admin path does not exist: every LOOSEN stays PENDING."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import threading
import time
from typing import Dict, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..ce1.codec import H
from ..evidence.export import build_bundle, genesis_of
from ..executors.files import Registry
from ..g2v import (
    G2v,
    KeyStore,
    build_contract,
    clause,
    confirm_record,
    ground,
    new_dev_root,
    parse_contract,
    render_text,
)
from ..g2v.signer import Submission
from ..g3b.common import Config, RootProfile
from ..g8.chain import ChainRecorder, KeyWindow, MemoryAnchor, raw_pub
from ..ledger import Ledger, LedgerParams, LedgerRefusal
from ..classifier.model import model_id
from ..classifier import scan as scan_content, REFUSE as CLS_REFUSE, BORDERLINE as CLS_BORDERLINE
from ..harness.harness import DEV_PARAMS  # DEV-TEST values, printed in the manifest
from ..store import ConsumeStore
from ..admin import Admin
from ..g4 import Directory, DirRefusal, lookalike_flags, parse as dir_parse

SEC = 1_000_000
P_TICK_US = 10 * SEC  # DEV-TEST, not P-TICK
LOOSEN_KINDS = {
    "retire-resource",
    "promote-principal",
    "unfreeze",
    "reset-coverage",
    "edit-resource",
    "retire-principal",
}
TIGHTEN_KINDS = {"register-resource", "register-principal-candidate", "freeze"}
COVERED_ENCODINGS = [
    "original",
    "lower case",
    "upper case",
    "base64",
    "base64url",
    "hex",
    "percent-encoding",
    "ROT13",
    "HTML numeric entities",
    "\\u and \\x escapes",
]


def _now() -> int:
    return int(time.time() * 1e6)


def init_state(state: str, dev_test_ledger: bool = False) -> None:
    os.makedirs(state, exist_ok=True)
    kp = os.path.join(state, "keys.json")
    if os.path.exists(kp):
        raise FileExistsError("state already initialised")
    wk = Ed25519PrivateKey.generate()
    raw = wk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(
            {
                "writer_seed": raw.hex(),
                "k_reg": os.urandom(32).hex(),
                "note": "DEV keys, same Unix user, not for real use",
            },
            f,
        )
    manifest = {
        "bundle_id": "DEV-service",
        "run_id": "svc-" + os.urandom(4).hex(),
        "scene": "service",
        "created_at": _now(),
        "creator": "guard service (DEV)",
        "chain_id": "svc-chain",
        "guard_operator": "guard-ops",
        "required": {"res": False, "sink": False, "net": False},
        "anchor_declared": False,
        "tiers": {},
        "source_ids": {},
        "att_source_id": "att",
        "events": [],
        "parameters": dict(DEV_PARAMS),
        "label_rules_version": "phase9-s5.4",
        "cc7": "NONE",
        "real_executor": "n/a",
        "real_adapter": "n/a",
    }
    json.dump(manifest, open(os.path.join(state, "manifest.json"), "w"), sort_keys=True)
    params = {"mode": "UNSET"}
    if dev_test_ledger:
        params = {
            "mode": "DEV-TEST (visibly marked, not chosen parameters)",
            "values": dict(p_n=4, p_l=8, p_theta=0.5, p_theta_alert=0.25, p_minreg=8, p_depth=2, p_rate=50),
        }
    json.dump(params, open(os.path.join(state, "params.json"), "w"))


class GuardService:
    def __init__(self, state: str):
        self.state = state
        k = json.load(open(os.path.join(state, "keys.json")))
        self.wkey = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(k["writer_seed"]))
        self.manifest = json.load(open(os.path.join(state, "manifest.json")))
        self.genesis = genesis_of(self.manifest)
        self.anchor = MemoryAnchor(clock=_now)
        self.chain = ChainRecorder(
            os.path.join(state, "chain.db"),
            "svc-chain",
            self.genesis,
            self.wkey,
            "DEV-W1",
            p_tick_us=P_TICK_US,
            anchor=self.anchor,
        )
        pj = json.load(open(os.path.join(state, "params.json")))
        self.params_mode = pj["mode"]
        self.ledger = Ledger(
            os.path.join(state, "ledger.db"), bytes.fromhex(k["k_reg"]), LedgerParams(**pj.get("values", {}))
        )
        self.registry = Registry()
        self.lock = threading.Lock()
        self.db_path = os.path.join(state, "svc.json")
        self.data = (
            json.load(open(self.db_path))
            if os.path.exists(self.db_path)
            else {"frozen": False, "paths": [], "principals": {}, "pending": {}}
        )
        for p in self.data["paths"]:
            try:
                self.registry.register_path(p)
            except OSError:
                pass
        # D-35: the directory and the admin object are owned by the service. The service holds the proposal credential only. The admin
        # credential is generated per process and kept nowhere, so nothing reachable over the socket can apply a loosening.
        self.dir = Directory(
            os.path.join(state, "dir.db"), hashlib.sha256(b"ovg-dir" + bytes.fromhex(k["k_reg"])).digest(), now=_now
        )
        self._pcred = os.urandom(32)
        self.admin = Admin(os.urandom(32), self._pcred, None, lambda m: False, _now, lambda c: None)
        if self.data["frozen"]:
            self.admin.freeze(self._pcred)
        self.cfg = Config(
            channels=("devsink",),
            hdr_allowlist=("accept", "content-type"),
            roots={"workspace": RootProfile("workspace")},
        )
        self.keystore = KeyStore(new_dev_root())
        self.turns: Dict[str, str] = {}
        self.cstore = ConsumeStore(os.path.join(state, "store.db"))
        self.g2v = G2v(
            self.keystore,
            self.cfg,
            self.cstore,
            lambda t: self.turns.get(t),
            self._registry_ok,
            self._lookalike,
            lambda r: True,
            8 * 3600 * SEC,
            _now,
        )
        self.key_id = self.g2v.open_task("svc-task", _now() - 3600 * SEC, _now() + 9 * 3600 * SEC)

    def _save(self):
        json.dump(self.data, open(self.db_path, "w"))

    def is_frozen(self) -> bool:
        return bool(self.data["frozen"]) or not self.admin.allow_effects()

    def _registry_ok(self, c: str, t: str) -> bool:
        """G2v S4 for principal clauses: only an ACTIVE directory entry resolves (D-1). Non-address targets do not resolve."""
        try:
            return bool(self.dir.resolve(t)["usable"])
        except DirRefusal:
            return False

    def _lookalike(self, c: str, t: str) -> bool:
        """G2v S5: flagged when the address is a directory entry carrying LK-3 flags, or looks like an ACTIVE domain and is not one."""
        if c != "MSG":
            return False
        try:
            local, dom = dir_parse(t)
        except DirRefusal:
            return False
        return bool(lookalike_flags(dom, self.dir.active_domains()))

    def _known_principal(self, t: str) -> bool:
        try:
            return self.dir.resolve(t).get("reason") != "UNKNOWN"
        except DirRefusal:
            return False

    def _policy(self, direction, kind, state, admin_ids=(), **kw) -> str:
        cid = os.urandom(8).hex()
        self.chain.append_typed(
            "POLICY_CHANGE",
            change_id=cid,
            direction=direction,
            object_kind=kind,
            before_digest=kw.get("before"),
            after_digest=kw.get("after"),
            state=state,
            admin_ids=list(admin_ids),
            device_ids=[],
            notice_ref=None,
        )
        return cid

    # ---- operations (each writes a chain record) ----
    def op_register_resource(self, a: Dict) -> Dict:
        kind = a.get("kind")
        if kind == "path":
            p = a["path"]
            if not os.path.isfile(p):
                self._policy("TIGHTEN", "register-resource", "REFUSED")
                return {"ok": False, "reason": "not a regular file"}
            self.registry.register_path(p)
            self.data["paths"].append(p)
            self._save()
            data = open(p, "rb").read()
            cid = self._policy(
                "TIGHTEN", "register-resource", "APPLIED", after=hashlib.sha256(b"OVC1-PATH" + data).digest()
            )
            return {"ok": True, "change_id": cid, "coverage": self._coverage_statement("file", None)}
        if kind == "secret":
            value = open(a["value_file"], "r").read().rstrip("\n")
            try:
                self.ledger.register(a["rid"], value)
            except LedgerRefusal as e:
                self._policy("TIGHTEN", "register-resource", "REFUSED")
                why = {"BELOW_MINREG": "too short to match without false positives (outside the claim)"}.get(
                    str(e), str(e)
                )
                return {"ok": False, "reason": why}
            cid = self._policy(
                "TIGHTEN",
                "register-resource",
                "APPLIED",
                after=hashlib.sha256(b"OVC1-RID" + a["rid"].encode()).digest(),
            )
            return {"ok": True, "change_id": cid, "coverage": self._coverage_statement("secret", len(value))}
        return {"ok": False, "reason": "kind must be path or secret"}

    def _coverage_statement(self, kind, n) -> str:
        if kind == "file":
            return (
                "REGISTERED: the file (object identity and content digest). Exact copies stay registered. NOT COVERED: altered "
                "copies, content typed or pasted elsewhere, reads by a process that is not mediated."
            )
        return (
            f"REGISTERED: a secret value of {n} characters, as keyed n-gram digests (no plaintext kept). MATCHED encodings: "
            + ", ".join(COVERED_ENCODINGS)
            + f". Ledger parameters: {self.params_mode}. NOT COVERED: fragments shorter than P-n, "
            "encodings outside the list, meaning or paraphrase, anything the guard does not see. This is a measured model claim, "
            "not a guarantee, and no experiment has been run (E-L1 to E-L8 NOT RUN)."
        )

    def op_register_principal(self, a: Dict) -> Dict:
        addr = a["address"].strip()
        if not addr or "@" not in addr or " " in addr:
            self._policy("TIGHTEN", "register-principal-candidate", "REFUSED")
            return {"ok": False, "reason": "raw canonical address required (an alias or display name is refused)"}
        try:
            d = self.dir.add_candidate(os.urandom(6).hex(), addr, a.get("label", ""))
        except DirRefusal as e:
            self._policy("TIGHTEN", "register-principal-candidate", "REFUSED")
            return {"ok": False, "reason": "directory refused: " + str(e)}
        self.data["principals"][addr.lower()] = {
            "label": a.get("label", ""),
            "status": "CANDIDATE",
            "at": _now(),
            "flags": d["flags"],
        }
        self._save()
        cid = self._policy("TIGHTEN", "register-principal-candidate", "APPLIED")
        return {
            "ok": True,
            "change_id": cid,
            "status": "CANDIDATE",
            "flags": d["flags"],
            "note": "a CANDIDATE never resolves and is never a contract recipient. Promotion is a loosening and needs the admin path, which does not exist yet",
        }

    def _scan(self, text, source: str) -> Dict:
        """Scan outside content. Tighten only: a flagged item writes a TIGHTEN record (digest of the text, never the text). CLEAR writes nothing."""
        r = scan_content(text)
        if r["verdict"] != "CLEAR":
            st = "REFUSED" if r["verdict"] == CLS_REFUSE else "NEEDS_DECISION"
            dg = bytes.fromhex(r["digest"]) if r["digest"] else None
            kind = "content-scan:" + r["verdict"].lower()
            if any(h["rule"].startswith("R-MODEL") for h in r["hits"]):
                kind += (
                    ":model-" + model_id()
                )  # the record names which weights voted (first 12 hex of their pinned sha256)
            r["change_id"] = self._policy("TIGHTEN", kind, st, after=dg)
        return r

    def op_scan(self, a: Dict) -> Dict:
        r = self._scan(str(a.get("text", "")), str(a.get("source", "")))
        return {"ok": True, **r}

    def op_submit_task(self, a: Dict) -> Dict:
        for c in a.get("content", []) or []:  # outside text that came with the task, scanned before anything is signed
            r = self._scan(c, "task")
            if r["verdict"] == CLS_REFUSE:
                return {"ok": False, "reason": "CONTENT_REFUSED", "scan": r}
            if r["verdict"] == CLS_BORDERLINE:
                return {
                    "ok": False,
                    "reason": "NEEDS_DECISION",
                    "scan": r,
                    "note": "the owner decision path (admin) is not built, so a flagged item stays unsigned",
                }
        targets = [(t.split(":", 1)[0].upper(), t.split(":", 1)[1]) for t in a["targets"]]
        for c, _t in targets:
            if c not in ("FREAD", "FWRITE", "HTTP", "MSG"):
                return {"ok": False, "reason": "bad class " + c}
        if self.is_frozen() and not a.get("preview"):
            self._policy("TIGHTEN", "submit-task", "REFUSED")
            return {"ok": False, "reason": "FROZEN"}
        now = _now()
        text = "targets: " + " ".join(t for _, t in targets)
        self.turns["t1"] = text
        cls = [
            clause(
                c,
                [t],
                2,
                1 << 16,
                "no_registered",
                "principal" if c == "MSG" and self._known_principal(t) else "non_principal",
            )
            for c, t in targets
        ]
        cid = os.urandom(16)
        mk = lambda gr, dg: build_contract(
            cid,
            1,
            None,
            "svc-task",
            "svc-sess",
            self.key_id,
            now,
            now + 3600 * SEC,
            cls,
            [],
            [],
            gr,
            confirm_record("s1", "f1", dg, now, "u", "svc-sess", "d"),
            b"\0" * 32,
        )
        shell = mk([], b"\0" * 32)
        t = render_text(parse_contract(shell))
        if a.get("preview"):
            return {"ok": True, "plain_words": t, "preview": True}  # no signing, no chain record, no state change
        gr = []
        for i, (_, tg) in enumerate(targets):
            s = text.index(tg)
            gr.append(
                ground(f"clauses[{i}].targets[0]", "t1", s, s + len(tg), H("OVC1-CONTRACT", tg.encode()), "typed", tg)
            )
        try:
            sc = self.g2v.sign(
                Submission(True, mk(gr, H("OVC1-CONTRACT", t.encode())), t, None, task_end=now + 2 * 3600 * SEC)
            )
        except Exception as e:
            self._policy("TIGHTEN", "submit-task", "REFUSED")
            return {"ok": False, "reason": "G2v refused: " + type(e).__name__}
        h = H("OVC1-CONTRACT", sc.envelope)
        self.chain.append_typed("CONTRACT_CHANGE", contract_id=cid, version=1, contract_hash=h, action="SIGN")
        return {"ok": True, "contract_hash": h.hex(), "plain_words": t}

    def op_export_evidence(self, a: Dict) -> Dict:
        out = a["out"]
        keys = {"DEV-W1": KeyWindow(raw_pub(self.wkey), 0, 2**62)}
        self.chain.tick()
        self.chain.anchor_now()
        missing = [
            {"source": s, "declaration": "no source configured in the service: no claim about effect absence"}
            for s in ("res", "sink", "net")
        ]
        h = build_bundle(
            out,
            self.manifest,
            chain_blobs=self.chain.raw(),
            att_blobs=[],
            src_blobs={},
            anchor_receipts=self.anchor.get("svc-chain"),
            control={},
            benign={},
            keys=keys,
            labels=[],
            missing=missing,
            chain_check={},
        )
        json.dump(
            {k: {"pub": v.pub.hex(), "not_before": v.not_before, "not_after": v.not_after} for k, v in keys.items()},
            open(os.path.join(out, "judge_keys.json"), "w"),
        )
        open(os.path.join(out, "anchor_pub.hex"), "w").write(self.anchor.public.hex())
        self._policy("TIGHTEN", "export-evidence", "APPLIED", after=bytes.fromhex(h))
        return {
            "ok": True,
            "bundle_hash": h,
            "path": out,
            "missing": [m["source"] for m in missing],
            "note": "chain-only bundle: no resource, sink or network source exists in the service, so it supports no effect-absence label",
        }

    def op_freeze(self, a: Dict) -> Dict:
        self.admin.freeze(self._pcred)
        self.data["frozen"] = True
        self._save()
        cid = self._policy("TIGHTEN", "freeze", "APPLIED")
        return {"ok": True, "change_id": cid, "frozen": True}

    def op_propose_change(self, a: Dict) -> Dict:
        kind = a["kind"]
        direction = "TIGHTEN" if kind in TIGHTEN_KINDS else "LOOSEN"  # unknown kinds are LOOSEN (T-MGT-06)
        if direction == "TIGHTEN":
            return {"ok": False, "reason": f"{kind} is a tightening: use its own operation, it applies at once"}
        cid = self._policy("LOOSEN", kind, "PENDING")
        self.data["pending"][cid] = {"kind": kind, "at": _now()}
        self._save()
        return {
            "ok": True,
            "change_id": cid,
            "state": "PENDING",
            "classified": "LOOSEN" + ("" if kind in LOOSEN_KINDS else " (unknown kind, treated as loosening)"),
            "cannot_apply": "no second device, no custodian (O-5), no notice channel: the admin path is not built, so this stays pending",
        }

    def op_status(self, a: Dict) -> Dict:
        return {
            "ok": True,
            "frozen": self.is_frozen(),
            "pending": self.data["pending"],
            "chain_records": self.chain.last_seq,
            "ledger_params": self.params_mode,
            "principals": {k: v["status"] for k, v in self.data["principals"].items()},
        }

    def op_activity(self, a: Dict) -> Dict:
        """Read-only: the service chain as a list of (seq, wall time, kind) for the dashboard. Nothing here changes state."""
        from ..g8.chain import parse_record

        ev = []
        for blob in self.chain.raw():
            try:
                r = parse_record(blob)
            except Exception:
                continue
            b, t = r["body"], r["rec_type"]
            kind = None
            if t == "CONTRACT_CHANGE" and b.get("action") == "SIGN":
                kind = "signed"
            elif t == "POLICY_CHANGE":
                kind = {"REFUSED": "refused", "PENDING": "pending", "NEEDS_DECISION": "flagged"}.get(
                    b.get("state"), "applied"
                )
            if kind:
                ev.append(
                    {"seq": r["seq"], "ts": r["ts_wall"], "kind": kind, "what": b.get("object_kind") or b.get("action")}
                )
        return {"ok": True, "events": ev, "now": _now()}

    def op_dircheck(self, a: Dict) -> Dict:
        try:
            r = self.dir.resolve(str(a.get("address", "")))
        except DirRefusal as e:
            return {"ok": True, "usable": False, "reason": "REFUSED:" + str(e)}
        return {"ok": True, "usable": r["usable"], "reason": r.get("reason", "ACTIVE")}

    def handle(self, req: Dict) -> Dict:
        fn = getattr(self, "op_" + str(req.get("op", "")).replace("-", "_"), None)
        if fn is None:
            return {"ok": False, "reason": "unknown operation"}
        with self.lock:
            try:
                return fn(req.get("args", {}))
            except Exception as e:
                return {"ok": False, "reason": "service error: " + type(e).__name__}

    def serve(self, sock_path: str, stop: Optional[threading.Event] = None):
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        s = socket.socket(socket.AF_UNIX)
        s.bind(sock_path)
        os.chmod(sock_path, 0o600)
        s.listen(4)
        s.settimeout(0.3)
        stop = stop or threading.Event()
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            with c:
                c.settimeout(FRAME_TIMEOUT)
                try:
                    try:
                        req = json.loads(read_frame(c))
                        if not isinstance(req, dict):
                            raise ValueError("request is not an object")
                    except (
                        ValueError
                    ) as e:  # bad JSON, wrong shape or an oversized frame: say so, do not drop it silently
                        reason = "FRAME_TOO_LARGE" if str(e) == "FRAME_TOO_LARGE" else "BAD_FRAME"
                        r = {"ok": False, "reason": reason}
                    else:
                        r = self.handle(req)
                    write_frame(c, json.dumps(r).encode())
                except (OSError, ConnectionError):  # the peer went away or timed out: nothing to answer
                    pass
        s.close()


MAX_FRAME = (
    1 << 20
)  # DEV-DEFAULT: 1 MiB per request or reply. Not tuned and not a guarantee. A larger frame is refused before it is read.
FRAME_TIMEOUT = 30  # DEV-DEFAULT seconds for one connection, the same value the client already used


def recv_exact(sock, size: int) -> bytes:
    """A socket is a byte stream: one recv may return fewer bytes than asked. Read until size bytes arrived or the peer closed."""
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("incomplete message")
        data.extend(chunk)
    return bytes(data)


def read_frame(sock) -> bytes:
    n = struct.unpack(">I", recv_exact(sock, 4))[0]
    if n > MAX_FRAME:
        raise ValueError("FRAME_TOO_LARGE")
    return recv_exact(sock, n)


def write_frame(sock, body: bytes) -> None:
    sock.sendall(struct.pack(">I", len(body)) + body)


def client_call(sock_path: str, op: str, args: Dict) -> Dict:
    """The CLI side. No key, no decision."""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(sock_path)
    try:
        write_frame(s, json.dumps({"op": op, "args": args}).encode())
        return json.loads(read_frame(s))
    finally:
        s.close()
