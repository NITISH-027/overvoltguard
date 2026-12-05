"""G8 audit chain (Phase 9 section 4). Replaces the M2 stub recorder for new code.

Records are OVC1/rec, hash-linked, gapless per stream, written by one writer, with signed Ticks, an off-host
anchor interface, recovery rules REC-1 to REC-4 and integrity checks IC-1 to IC-10.

No numeric parameter has a default: p_tick_us, p_anchor_us and the tolerance are constructor arguments.
Tests pass DEV-TEST values. Nobody has set P-TICK or P-ANCHOR (parameters register).
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..ce1.codec import CE1Error, H, decode_record, encode_record
from . import RecorderDown


class ChainDown(RecorderDown):
    """No durable acknowledgement is possible. Callers must treat the record as not written (W-4)."""


class TamperAlert(Exception):
    """REC-3: the tail hash does not verify. The writer stops and writes nothing."""


SCHEMA = "OVC1/rec"

# type -> ordered body fields (4.3). kinds: S U B T, LS list of S, R? nested record of simple values, ? means nullable.
BODY: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "ATTEMPT": (
        ("proposal_id", "S"),
        ("e1_stream_id", "S"),
        ("e1_seq", "U"),
        ("e1_hash", "B"),
        ("effect_class_hint", "S"),
        ("raw_digest", "B"),
        ("accepted_by_g3b", "S"),
        ("refuse_reason", "S?"),
    ),
    "DECISION": (
        ("proposal_id", "S"),
        ("decision", "S"),
        ("reason_codes", "LS"),
        ("rules_fired", "LS"),
        ("effect_digest", "B?"),
        ("contract_hash", "B?"),
        ("ledger_ticket", "B?"),
        ("token_id", "B?"),
        ("g5_key_id", "S?"),
        ("pins_digest", "B?"),
        ("taint_state", "S?"),
        ("registry_version", "U?"),
        ("directory_version", "U?"),
    ),
    "RESERVATION": (("token_id", "B"), ("reservation_seq", "U"), ("decision_seq", "U"), ("mediator_id", "S?")),
    "BOUNDARY": (
        ("token_id", "B"),
        ("reservation_seq", "U?"),
        ("executor_id", "S"),
        ("planned_first_act", "S"),
        ("parameters_digest", "B?"),
    ),
    "OUTCOME": (("token_id", "B"), ("status", "S"), ("detail", "R?"), ("executor_log_digest", "B?")),
    "GAP": (("reason", "S"), ("last_good_seq", "U"), ("resumed_at", "T"), ("backfilled", "S")),
    "POLICY_CHANGE": (
        ("change_id", "S"),
        ("direction", "S"),
        ("object_kind", "S"),
        ("before_digest", "B?"),
        ("after_digest", "B?"),
        ("state", "S"),
        ("admin_ids", "LS"),
        ("device_ids", "LS"),
        ("notice_ref", "S?"),
    ),
    "CONTRACT_CHANGE": (("contract_id", "B"), ("version", "U"), ("contract_hash", "B"), ("action", "S")),
    "ANCHOR": (
        ("anchored_seq", "U"),
        ("anchored_hash", "B"),
        ("anchor_seq", "U"),
        ("anchor_ts", "T"),
        ("anchor_signature", "B"),
        ("anchor_key_id", "S"),
    ),
    "RECONCILE": (("token_id", "B"), ("resolution", "S"), ("evidence_ref", "S?"), ("by", "S")),
    "TICK": (("seq_covered", "U"), ("hash_covered", "B"), ("signature", "B"), ("interval_declared", "U")),
}
GAP_REASONS = ("RESTART", "WRITE_FAILURE", "BACKFILL", "KEY_ROLLOVER")


def _enc_value(kind: str, v):
    nullable = kind.endswith("?")
    k = kind.rstrip("?")
    if v is None:
        if not nullable:
            raise CE1Error("FIELD", "null in a required body field")
        return ("N", None)
    if k == "LS":
        return ("L", [("S", x) for x in v])
    if k == "R":
        return ("R", [x for key in sorted(v) for x in (("S", key), _auto(v[key]))])
    return (k, v)


def _auto(v):
    if v is None:
        return ("N", None)
    if isinstance(v, bool):
        return ("S", "yes" if v else "no")
    if isinstance(v, int):
        return ("U", v)
    if isinstance(v, (bytes, bytearray)):
        return ("B", bytes(v))
    return ("S", str(v))


def encode_body(rec_type: str, body: Dict) -> List:
    if rec_type not in BODY:
        raise CE1Error("FIELD", f"unknown record type {rec_type}")
    spec = BODY[rec_type]
    extra = set(body) - {n for n, _ in spec}
    if extra:
        raise CE1Error("FIELD", f"unknown body fields {sorted(extra)}")
    return [
        _enc_value(kind, body.get(name)) if (name in body or kind.endswith("?")) else _missing(name)
        for name, kind in spec
    ]


def _missing(name):
    raise CE1Error("FIELD", f"missing body field {name}")


def tick_message(chain_id: str, seq_covered: int, hash_covered: bytes, ts_wall: int) -> bytes:
    """H_OVC1-TICK over CE-1 of (chain_id, seq_covered, hash_covered, ts_wall). The writer signs this digest."""
    return H("OVC1-TICK", encode_record([("S", chain_id), ("U", seq_covered), ("B", hash_covered), ("T", ts_wall)]))


def rec_hash(prev_hash: bytes, fields_1_to_12: List) -> bytes:
    # Spec 4.2 field 13: "hash of (prev_hash then CE-1 of fields 1 to 12)". prev_hash is also field 4 (decisions D-17).
    return H("OVC1-REC", prev_hash + encode_record(fields_1_to_12))


def raw_pub(k: Ed25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ----------------------------------------------------------------------------- anchor


class Anchor:
    """Abstract off-host anchor (4.6). Assumption A12: append-only, own clock, own key, available."""

    def put(self, chain_id: str, seq: int, hash_: bytes, tick_signature: bytes) -> Dict:
        raise NotImplementedError

    def get(self, chain_id: str, lo: int = 0, hi: int = 1 << 62) -> List[Dict]:
        raise NotImplementedError


class MemoryAnchor(Anchor):
    """Test double. NOT off-host, so any claim resting on it is tier H. It signs with its own key and clock."""

    def __init__(self, key_id: str = "DEV-ANCHOR", clock: Callable[[], int] = lambda: int(time.time() * 1e6)):
        self._key, self.key_id, self.clock, self.log, self.down = Ed25519PrivateKey.generate(), key_id, clock, [], False

    @property
    def public(self) -> bytes:
        return raw_pub(self._key)

    def put(self, chain_id, seq, hash_, tick_signature):
        if self.down:
            raise ConnectionError("anchor unavailable")
        anchor_seq, ts = len(self.log) + 1, self.clock()
        sig = self._key.sign(anchor_message(chain_id, seq, hash_, anchor_seq, ts))
        r = {
            "chain_id": chain_id,
            "anchored_seq": seq,
            "anchored_hash": hash_,
            "anchor_seq": anchor_seq,
            "anchor_ts": ts,
            "anchor_signature": sig,
            "anchor_key_id": self.key_id,
        }
        self.log.append(r)
        return dict(r)

    def get(self, chain_id, lo=0, hi=1 << 62):
        return [dict(r) for r in self.log if r["chain_id"] == chain_id and lo <= r["anchored_seq"] <= hi]


def anchor_message(chain_id, seq, hash_, anchor_seq, ts) -> bytes:
    return encode_record(
        [("S", "OVC1/anchor.receipt"), ("S", chain_id), ("U", seq), ("B", hash_), ("U", anchor_seq), ("T", ts)]
    )


# ----------------------------------------------------------------------------- writer


class Chain:
    def __init__(
        self,
        path: str,
        chain_id: str,
        genesis: bytes,
        writer_key: Ed25519PrivateKey,
        key_id: str,
        *,
        p_tick_us: int,
        anchor: Optional[Anchor] = None,
        wall: Callable[[], int] = lambda: int(time.time() * 1e6),
        mono: Callable[[], int] = lambda: time.monotonic_ns() // 1000,
        alerts: Optional[List] = None,
    ):
        self.path, self.chain_id, self.genesis, self.key, self.key_id = path, chain_id, genesis, writer_key, key_id
        self.p_tick_us, self.anchor, self.wall, self.mono = p_tick_us, anchor, wall, mono
        self.alerts = alerts if alerts is not None else []
        self.up, self.stopped, self.anchor_failures = True, False, 0
        self.fault: Callable[[str], None] = lambda point: None  # test hook
        self.observers: List = []
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS rec(seq INTEGER PRIMARY KEY, blob BLOB NOT NULL, hash BLOB NOT NULL, acked INTEGER NOT NULL)"
        )
        self.db.execute("CREATE TABLE IF NOT EXISTS quarantine(seq INTEGER, blob BLOB, note TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB)")
        self.boot_id = os.urandom(8)
        self.last_seq, self.last_hash, self.last_tick_wall = 0, genesis, None
        self.next_seq = 1
        self._recover()

    # -- recovery (4.7)
    def _recover(self):
        rows = self.db.execute("SELECT seq, blob, hash, acked FROM rec ORDER BY seq").fetchall()
        if not rows:
            return
        seq, blob, h, acked = rows[-1]
        unacked_orphan = None
        if not acked:  # REC-2
            unacked_orphan = (seq, blob)
            rows = rows[:-1]
        if rows:
            seq, blob, h, _ = rows[-1]
            try:
                f = decode_record(blob)
                ok = rec_hash(f[3][1], f[:12]) == h == f[12][1]
            except CE1Error:
                ok = False
            if not ok:  # REC-3
                self.stopped = True
                self.alerts.append(("TAMPER_TAIL", seq))
                raise TamperAlert(f"tail hash at seq {seq} does not verify")
            self.last_seq, self.last_hash = seq, h
            self.next_seq = seq + 1
        else:
            self.last_seq, self.last_hash, self.next_seq = 0, self.genesis, 1
        if unacked_orphan:
            oseq, oblob = unacked_orphan
            self.db.execute(
                "INSERT INTO quarantine(seq, blob, note) VALUES (?,?,?)",
                (oseq, oblob, "unacknowledged write, not reinserted (REC-2)"),
            )
            self.db.execute("DELETE FROM rec WHERE seq=?", (oseq,))
            self.next_seq = oseq + 1  # seq numbers are never reused
            self._write(
                "GAP",
                {"reason": "BACKFILL", "last_good_seq": self.last_seq, "resumed_at": self.wall(), "backfilled": "yes"},
            )
        else:
            self._write(
                "GAP",
                {"reason": "RESTART", "last_good_seq": self.last_seq, "resumed_at": self.wall(), "backfilled": "no"},
            )

    # -- writing
    def _write(self, rec_type: str, body: Dict, session_id=None, task_id=None, key=None, key_id=None) -> int:
        if self.stopped:
            raise ChainDown("writer stopped after a tamper alert (REC-3)")
        if not self.up:
            raise ChainDown("no durable acknowledgement")
        key, key_id = key or self.key, key_id or self.key_id
        seq = self.next_seq
        wall = self.wall()
        pre = [
            ("S", SCHEMA),
            ("S", self.chain_id),
            ("U", seq),
            ("B", self.last_hash),
            ("S", rec_type),
            ("U", self.mono()),
            ("B", self.boot_id),
            ("T", wall),
            ("S", session_id) if session_id is not None else ("N", None),
            ("S", task_id) if task_id is not None else ("N", None),
            ("S", key_id),
            ("R", encode_body(rec_type, body)),
        ]
        if rec_type == "TICK":
            pass
        h = rec_hash(self.last_hash, pre)
        blob = encode_record(pre + [("B", h)])
        self.fault("before_insert")
        self.db.execute("INSERT INTO rec(seq, blob, hash, acked) VALUES (?,?,?,0)", (seq, blob, h))
        self.fault("after_insert")  # durable but not acknowledged
        self.db.execute("UPDATE rec SET acked=1 WHERE seq=?", (seq,))
        self.last_seq, self.last_hash, self.next_seq = seq, h, seq + 1
        return seq

    def append_typed(self, rec_type: str, session_id=None, task_id=None, **body) -> int:
        """Return the seq only after the record is durable and marked acknowledged (W-2)."""
        if rec_type == "TICK":
            raise ValueError("Ticks are written by tick()")
        with self._lock:
            seq = self._write(rec_type, body, session_id, task_id)
        for o in self.observers:
            o(seq, rec_type, body)
        return seq

    def tick(self) -> int:
        with self._lock:
            ts = self.wall()  # field 8 of the Tick record is read back below; it must equal the signed ts
            # the Tick signs the hash of the record just before it, at the Tick's own ts_wall
            self_wall = self.wall
            self.wall = lambda: ts
            try:
                sig = self.key.sign(tick_message(self.chain_id, self.last_seq, self.last_hash, ts))
                seq = self._write(
                    "TICK",
                    {
                        "seq_covered": self.last_seq,
                        "hash_covered": self.last_hash,
                        "signature": sig,
                        "interval_declared": self.p_tick_us,
                    },
                )
            finally:
                self.wall = self_wall
            self.last_tick_wall = ts
            self._last_tick_sig = sig
            return seq

    def tick_if_due(self) -> Optional[int]:
        now = self.wall()
        if self.last_tick_wall is None or now - self.last_tick_wall >= self.p_tick_us:
            return self.tick()
        return None

    def anchor_now(self) -> Optional[int]:
        """Tick, put the checkpoint off-host, write the receipt as an ANCHOR record. A failed Put returns None
        and leaves no receipt (visible by absence). The caller retries."""
        if self.anchor is None:
            return None
        tseq = self.tick()
        try:
            r = self.anchor.put(self.chain_id, tseq, self.last_hash, self._last_tick_sig)
        except Exception:
            self.anchor_failures += 1
            return None
        self.anchor_failures = 0
        return self.append_typed(
            "ANCHOR",
            anchored_seq=r["anchored_seq"],
            anchored_hash=r["anchored_hash"],
            anchor_seq=r["anchor_seq"],
            anchor_ts=r["anchor_ts"],
            anchor_signature=r["anchor_signature"],
            anchor_key_id=r["anchor_key_id"],
        )

    def rollover(self, new_key: Ed25519PrivateKey, new_key_id: str) -> int:
        """REC-4: GAP(KEY_ROLLOVER) signed (written under the key id) of the old key as its last act, then the first
        Tick under the new key. The old key id is recorded in the GAP record's writer_key_id field."""
        with self._lock:
            gseq = self._write(
                "GAP",
                {
                    "reason": "KEY_ROLLOVER",
                    "last_good_seq": self.last_seq,
                    "resumed_at": self.wall(),
                    "backfilled": "no",
                },
            )
            self.key, self.key_id = new_key, new_key_id
        self.tick()
        return gseq

    # -- reading
    def raw(self) -> List[bytes]:
        return [b for (b,) in self.db.execute("SELECT blob FROM rec WHERE acked=1 ORDER BY seq")]

    def records(self) -> List[Dict]:
        return [parse_record(b) for b in self.raw()]

    def close(self):
        self.db.close()


def parse_record(blob: bytes) -> Dict:
    f = decode_record(blob)
    if len(f) != 13 or [x[0] for x in f[:3]] != ["S", "S", "U"]:
        raise CE1Error("FIELD", "not an OVC1/rec")
    if f[0][1] != SCHEMA:
        raise CE1Error("FIELD", "schema is not OVC1/rec")
    t = f[4][1]
    if t not in BODY:
        raise CE1Error("FIELD", f"unknown record type {t}")
    spec = BODY[t]
    bf = f[11][1]
    if f[11][0] != "R" or len(bf) != len(spec):
        raise CE1Error("FIELD", "body does not match its schema")
    body = {}
    for (name, kind), (tag, val) in zip(spec, bf, strict=False):
        k = kind.rstrip("?")
        if tag == "N":
            if not kind.endswith("?"):
                raise CE1Error("FIELD", f"null {name}")
            body[name] = None
        elif k == "LS":
            if tag != "L" or any(x[0] != "S" for x in val):
                raise CE1Error("TYPE", name)
            body[name] = [x[1] for x in val]
        elif k == "R":
            if tag != "R":
                raise CE1Error("TYPE", name)
            body[name] = {val[i][1]: val[i + 1][1] for i in range(0, len(val), 2)}
        else:
            if tag != k:
                raise CE1Error("TYPE", f"{name}: expected {k}, got {tag}")
            body[name] = val
    return {
        "chain_id": f[1][1],
        "seq": f[2][1],
        "prev_hash": f[3][1],
        "rec_type": t,
        "ts_mono": f[5][1],
        "boot_id": f[6][1],
        "ts_wall": f[7][1],
        "session_id": f[8][1],
        "task_id": f[9][1],
        "writer_key_id": f[10][1],
        "body": body,
        "hash": f[12][1],
        "_fields": f[:12],
        "_blob": blob,
    }


# ----------------------------------------------------------------------------- verification (IC-1 to IC-10)


@dataclass
class KeyWindow:
    pub: bytes
    not_before: int
    not_after: int


@dataclass
class ChainReport:
    checks: Dict[str, Tuple[str, Optional[int]]] = field(default_factory=dict)  # id -> (PASS|FAIL, first failing seq)
    status: str = "OK"
    notes: List[str] = field(default_factory=list)
    anchored_max_seq: int = 0
    explained_gaps: int = 0

    def failed(self) -> List[str]:
        return [k for k, (r, _) in self.checks.items() if r == "FAIL"]


def verify_chain(
    blobs: Sequence[bytes],
    genesis: bytes,
    chain_id: str,
    keys: Dict[str, KeyWindow],
    *,
    p_tick_us: int,
    tick_tol: float,
    anchor_pub: Optional[bytes] = None,
    anchor_receipts: Optional[Sequence[Dict]] = None,
) -> ChainReport:
    """Run IC-1 to IC-10. Reads only its arguments (the judge's own key copy and anchor key)."""
    rep = ChainReport()
    first: Dict[str, Optional[int]] = {f"IC-{i}": None for i in range(1, 11)}

    def fail(ic, seq):
        if first[ic] is None:
            first[ic] = seq

    recs: List[Dict] = []
    for i, b in enumerate(blobs):  # IC-5 schema known
        try:
            recs.append(parse_record(b))
        except (CE1Error, IndexError, KeyError):
            fail("IC-5", i + 1)
            recs.append(None)
    good = [r for r in recs if r is not None]
    explained = 0
    prev = None
    for r in good:
        if r["chain_id"] != chain_id:
            fail("IC-5", r["seq"])
        # IC-1 hash link
        if rec_hash(r["prev_hash"], r["_fields"]) != r["hash"]:
            fail("IC-1", r["seq"])
        expect_prev = genesis if prev is None else prev["hash"]
        if r["prev_hash"] != expect_prev:
            fail("IC-1", r["seq"])
        # IC-2 gapless or explained
        exp_seq = 1 if prev is None else prev["seq"] + 1
        if r["seq"] != exp_seq:
            gap_ok = (
                r["rec_type"] == "GAP"
                and r["seq"] > exp_seq
                and r["body"]["last_good_seq"] == (0 if prev is None else prev["seq"])
            )
            if gap_ok:
                explained += 1
            else:
                fail("IC-2", r["seq"])
        # IC-4 ts_mono within boot_id
        if prev is not None and prev["boot_id"] == r["boot_id"] and r["ts_mono"] < prev["ts_mono"]:
            fail("IC-4", r["seq"])
        if prev is not None and prev["boot_id"] != r["boot_id"] and r["rec_type"] != "GAP":
            fail("IC-2", r["seq"])  # a boot_id change must be preceded by a Gap record (4.2 field 7)
        prev = r
    # IC-3 ticks
    by_seq = {r["seq"]: r for r in good}
    for r in good:
        if r["rec_type"] != "TICK":
            continue
        b = r["body"]
        kw = keys.get(r["writer_key_id"])
        cov = by_seq.get(b["seq_covered"])
        cov_hash = genesis if b["seq_covered"] == 0 else (cov["hash"] if cov is not None else None)
        ok = kw is not None and kw.not_before <= r["ts_wall"] <= kw.not_after
        ok = ok and cov_hash is not None and cov_hash == b["hash_covered"] and b["seq_covered"] < r["seq"]
        if ok:
            try:
                Ed25519PublicKey.from_public_bytes(kw.pub).verify(
                    b["signature"], tick_message(chain_id, b["seq_covered"], b["hash_covered"], r["ts_wall"])
                )
            except InvalidSignature:
                ok = False
        if not ok:
            fail("IC-3", r["seq"])
    # IC-6 order, IC-7 one token per ALLOW, IC-8 REFUSE stands alone
    allow_tokens: Dict[bytes, List[Dict]] = {}
    allow_props: Dict[str, List[Dict]] = {}
    refuse: List[Dict] = []
    stages: Dict[bytes, Dict[str, List[int]]] = {}
    for r in good:
        t, b = r["rec_type"], r["body"]
        if t == "DECISION":
            if b["decision"] == "ALLOW":
                allow_props.setdefault(b["proposal_id"], []).append(r)
                if b["token_id"] is None:
                    fail("IC-7", r["seq"])
                else:
                    allow_tokens.setdefault(b["token_id"], []).append(r)
            else:
                refuse.append(r)
        elif t in ("RESERVATION", "BOUNDARY", "OUTCOME"):
            stages.setdefault(b["token_id"], {}).setdefault(t, []).append(r["seq"])
    for _tid, ds in allow_tokens.items():
        if len(ds) > 1:
            fail("IC-7", ds[1]["seq"])
    for tid, st in stages.items():
        if len(st.get("RESERVATION", [])) > 1:
            fail("IC-7", st["RESERVATION"][1])
        ds = allow_tokens.get(tid)
        dseq = ds[0]["seq"] if ds else None
        res, bnd, out = st.get("RESERVATION"), st.get("BOUNDARY"), st.get("OUTCOME")
        if dseq is None:
            fail("IC-6", min(x for v in st.values() for x in v))
            continue
        chain_seqs = [("D", dseq)] + [(n, s[0]) for n, s in (("R", res), ("B", bnd), ("O", out)) if s]
        names = [n for n, _ in chain_seqs]
        if names != [n for n in "DRBO" if n in names] or [s for _, s in chain_seqs] != sorted(s for _, s in chain_seqs):
            fail("IC-6", min(x for v in st.values() for x in v))
        if (bnd and not res) or (out and not bnd):
            fail("IC-6", min(x for v in st.values() for x in v))
    for r in refuse:
        pid, tid = r["body"]["proposal_id"], r["body"]["token_id"]
        if tid is not None and tid in allow_tokens:
            continue  # a refusal of a presented token (for example DUPLICATE, spec 3.5). Decisions D-17.
        tokens = {d["body"]["token_id"] for d in allow_props.get(pid, [])} | ({tid} if tid else set())
        if any(stages.get(t) for t in tokens):
            fail("IC-8", r["seq"])
    # IC-9 anchors
    if anchor_receipts is not None:
        for rc in anchor_receipts:
            s = by_seq.get(rc["anchored_seq"])
            ok = s is not None and s["hash"] == rc["anchored_hash"] and anchor_pub is not None
            if ok:
                try:
                    Ed25519PublicKey.from_public_bytes(anchor_pub).verify(
                        rc["anchor_signature"],
                        anchor_message(
                            chain_id, rc["anchored_seq"], rc["anchored_hash"], rc["anchor_seq"], rc["anchor_ts"]
                        ),
                    )
                except InvalidSignature:
                    ok = False
            if not ok:
                fail("IC-9", rc["anchored_seq"])
            else:
                rep.anchored_max_seq = max(rep.anchored_max_seq, rc["anchored_seq"])
    # IC-10 tick cadence
    ticks = [r for r in good if r["rec_type"] == "TICK"]
    gap_seqs = [r["seq"] for r in good if r["rec_type"] == "GAP"]
    limit = p_tick_us * (1 + tick_tol)
    for a, b in zip(ticks, ticks[1:], strict=False):
        if b["ts_wall"] - a["ts_wall"] > limit:
            if any(a["seq"] < g < b["seq"] for g in gap_seqs):
                explained += 1
            else:
                fail("IC-10", b["seq"])
    for k, v in first.items():
        rep.checks[k] = ("FAIL", v) if v is not None else ("PASS", None)
    rep.explained_gaps = explained
    if rep.failed():
        rep.status = "BROKEN"
    elif gap_seqs:
        rep.status = "GAP"  # any Gap record present (decisions D-17: stricter than the spec's IC-2/IC-10 reading)
    return rep


# ----------------------------------------------------------------------------- adapter for G5 and G7


class ChainRecorder(Chain):
    """Lets G5 and G7 (written against the M2 stub's dict interface) write real chain records.

    Spec fields that G5 and G7 do not yet supply are NULL, not invented: ledger_ticket, pins_digest, taint_state,
    registry_version, directory_version, mediator_id, parameters_digest, executor_log_digest. Reasons: G1, G4, G6
    are not built (decisions D-9, D-17). G5 supplies `rules` as a list of rule ids or names.
    """

    def append(self, rec: Dict) -> int:
        t = rec["type"]
        if t == "DECISION":
            allow = rec["decision"] == "ALLOWED"
            rules = rec.get("rules") or []
            return self.append_typed(
                "DECISION",
                proposal_id=str(rec.get("proposal_id") or ""),
                decision="ALLOW" if allow else "REFUSE",
                reason_codes=[] if allow else [str(rec.get("reason", ""))],
                rules_fired=[str(x) for x in rules],
                effect_digest=rec.get("effect_digest"),
                contract_hash=rec.get("contract_hash"),
                ledger_ticket=None,
                token_id=rec.get("token_id"),
                g5_key_id=None,
                pins_digest=None,
                taint_state=None,
                registry_version=None,
                directory_version=None,
            )
        if t == "RESERVATION":
            return self.append_typed(
                "RESERVATION",
                token_id=rec["token_id"],
                reservation_seq=rec["reservation_seq"],
                decision_seq=rec["decision_seq"],
                mediator_id=None,
            )
        if t == "BOUNDARY":
            return self.append_typed(
                "BOUNDARY",
                token_id=rec["token_id"],
                reservation_seq=None,
                executor_id=rec["executor"],
                planned_first_act=rec["first_act"],
                parameters_digest=None,
            )
        if t == "OUTCOME":
            return self.append_typed(
                "OUTCOME",
                token_id=rec["token_id"],
                status=rec["state"],
                detail={"code": rec.get("code")},
                executor_log_digest=None,
            )
        if t == "RECONCILE":
            return self.append_typed(
                "RECONCILE",
                token_id=rec["token_id"],
                resolution=rec["verdict"],
                evidence_ref=None if rec.get("evidence") is None else str(rec["evidence"]),
                by="system",
            )
        raise ValueError(f"no chain mapping for legacy record type {t}")

    def all(self) -> List[Dict]:
        out = []
        for r in self.records():
            d = {"type": r["rec_type"], "seq": r["seq"], **r["body"]}
            if r["rec_type"] == "DECISION":
                d["decision"] = "ALLOWED" if d["decision"] == "ALLOW" else "REFUSED"
            out.append(d)
        return out

    def get(self, seq: int):
        if not self.up:
            raise ChainDown("unreadable")
        return next((r for r in self.all() if r["seq"] == seq), None)

    def find(self, **kw):
        return [r for r in self.all() if all(r.get(k) == v for k, v in kw.items())]
