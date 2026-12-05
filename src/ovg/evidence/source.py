"""Evidence source streams (4.1, 4.3, 5.2): signed, hash-linked, with heartbeats, and the source status function.

A source stream is its own stream with its own key and gapless sequence. Record layout `OVC1/src`:
schema, source_id, seq, prev_hash, kind (HEARTBEAT, OBS, ATT), ts_wall, key_id, body, hash, signature.
hash = H(OVC1-REC, prev_hash then CE-1 of fields 1 to 8). signature = Ed25519 over hash with the source key.

No numeric parameter has a default. Params must be given in full. Tests use DEV-TEST values.
"""

from __future__ import annotations

import ctypes
import errno
import ctypes.util
import os
import struct
import sys
import threading
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

from ..ce1.codec import CE1Error, H, KD, decode_record, encode_record
from ..g8.chain import KeyWindow, _auto

SCHEMA = "OVC1/src"
KINDS = ("HEARTBEAT", "OBS", "ATT")


@dataclass(frozen=True)
class Params:
    """Every value is required. None is chosen by this code. See the parameters register."""

    p_hb_us: int  # P-HB-s, declared heartbeat interval of this source
    p_hb_tol: float  # P-HB-TOL
    p_pre_us: int  # P-PRE
    p_deliv_us: int  # P-DELIV
    p_margin_us: int  # P-MARGIN
    p_clk_us: int  # P-CLK


def _body_fields(d: Dict) -> List:
    return [x for k in sorted(d) for x in (("S", k), _auto(d[k]))]


def _body_dict(fields: List) -> Dict:
    return {fields[i][1]: fields[i + 1][1] for i in range(0, len(fields), 2)}


class SourceWriter:
    def __init__(
        self,
        source_id: str,
        tier: str,
        key: Ed25519PrivateKey,
        key_id: str,
        genesis: bytes,
        wall: Callable[[], int],
        p_hb_us: int,
    ):
        if tier not in ("H", "O"):
            raise ValueError("tier must be H or O")
        self.source_id, self.tier, self.key, self.key_id, self.genesis = source_id, tier, key, key_id, genesis
        self.wall, self.p_hb_us = wall, p_hb_us
        self.blobs: List[bytes] = []
        self.seq, self.last_hash, self.counter, self.value = 0, genesis, 0, 0
        self._lock = threading.Lock()

    def _append(self, kind: str, body: Dict) -> bytes:
        with self._lock:
            self.seq += 1
            f = [
                ("S", SCHEMA),
                ("S", self.source_id),
                ("U", self.seq),
                ("B", self.last_hash),
                ("S", kind),
                ("T", self.wall()),
                ("S", self.key_id),
                ("R", _body_fields(body)),
            ]
            h = H("OVC1-REC", self.last_hash + encode_record(f))
            blob = encode_record(f + [("B", h), ("B", self.key.sign(h))])
            self.blobs.append(blob)
            self.last_hash = h
            return blob

    def heartbeat(self) -> bytes:
        self.counter += 1
        return self._append(
            "HEARTBEAT",
            {
                "source_id": self.source_id,
                "tier": self.tier,
                "counter": self.counter,
                "interval_declared": self.p_hb_us,
                "value": self.value,
            },
        )

    def observe(self, **body) -> bytes:
        return self._append("OBS", body)


def parse_src(blob: bytes) -> Dict:
    f = decode_record(blob)
    if (
        len(f) != 10
        or f[0] != ("S", SCHEMA)
        or [f[i][0] for i in (1, 2, 3, 4, 5, 6, 7, 8, 9)] != ["S", "U", "B", "S", "T", "S", "R", "B", "B"]
    ):
        raise CE1Error("FIELD", "not an OVC1/src record")
    if f[4][1] not in KINDS:
        raise CE1Error("FIELD", "unknown kind")
    return {
        "source_id": f[1][1],
        "seq": f[2][1],
        "prev_hash": f[3][1],
        "kind": f[4][1],
        "ts_wall": f[5][1],
        "key_id": f[6][1],
        "body": _body_dict(f[7][1]),
        "hash": f[8][1],
        "sig": f[9][1],
        "_f": f[:8],
    }


@dataclass
class SourceCheck:
    valid: bool
    reason: str = ""
    first_bad_seq: Optional[int] = None
    records: List[Dict] = field(default_factory=list)


def check_stream(blobs: Sequence[bytes], genesis: bytes, source_id: str, keys: Dict[str, KeyWindow]) -> SourceCheck:
    """Hash link, gapless seq, schema, signature under the judge's key copy and window, heartbeat counter +1."""
    prev_hash, prev_seq, prev_counter, recs = genesis, 0, 0, []
    for i, b in enumerate(blobs):
        try:
            r = parse_src(b)
        except (CE1Error, IndexError):
            return SourceCheck(False, "SCHEMA", i + 1)
        if r["source_id"] != source_id:
            return SourceCheck(False, "SOURCE_ID", r["seq"])
        if r["seq"] != prev_seq + 1:
            return SourceCheck(False, "SEQ_GAP", r["seq"])  # a dropped segment (T-WIT-08)
        if r["prev_hash"] != prev_hash or H("OVC1-REC", r["prev_hash"] + encode_record(r["_f"])) != r["hash"]:
            return SourceCheck(False, "HASH", r["seq"])
        kw = keys.get(r["key_id"])
        if kw is None or not (kw.not_before <= r["ts_wall"] <= kw.not_after):
            return SourceCheck(False, "KEY", r["seq"])
        try:
            Ed25519PublicKey.from_public_bytes(kw.pub).verify(r["sig"], r["hash"])
        except InvalidSignature:
            return SourceCheck(False, "SIGNATURE", r["seq"])
        if r["kind"] == "HEARTBEAT":
            c = r["body"].get("counter")
            if c != prev_counter + 1:
                return SourceCheck(False, "COUNTER", r["seq"])  # replay or skipped counter
            prev_counter = c
        prev_hash, prev_seq = r["hash"], r["seq"]
        recs.append(r)
    return SourceCheck(True, records=recs)


def window(t_att: int, p: Params) -> Tuple[int, int]:
    return t_att - p.p_pre_us, t_att + p.p_deliv_us + p.p_margin_us


def continuity(recs: Sequence[Dict], w0: int, w1: int, p: Params) -> bool:
    """Counters +1 and signatures were checked by check_stream. Here: heartbeats from at or before w0 through at or
    after w1 with no two consecutive heartbeats further apart than P-HB-s times (1 plus tol)."""
    hb = [r for r in recs if r["kind"] == "HEARTBEAT"]
    if not hb or hb[0]["ts_wall"] > w0 or hb[-1]["ts_wall"] < w1:
        return False
    limit = p.p_hb_us * (1 + p.p_hb_tol)
    # heartbeats relevant to the window: the last one at or before w0 up to the first one at or after w1
    start = max((i for i, r in enumerate(hb) if r["ts_wall"] <= w0), default=0)
    end = min((i for i, r in enumerate(hb) if r["ts_wall"] >= w1), default=len(hb) - 1)
    seg = hb[start : end + 1]
    return all(b["ts_wall"] - a["ts_wall"] <= limit for a, b in zip(seg, seg[1:], strict=False))


def source_status(
    blobs: Sequence[bytes],
    genesis: bytes,
    source_id: str,
    keys: Dict[str, KeyWindow],
    p: Params,
    t_att: int,
    expect_obs: Sequence[str] = (),
    effect_kind: str = "effect",
) -> Tuple[str, str]:
    """5.2. Return (status, reason). A SILENT source never reads OK or NONZERO for that window."""
    if not blobs:
        return "MISSING", "no stream"
    chk = check_stream(blobs, genesis, source_id, keys)
    if not chk.valid:
        return "INVALID", f"{chk.reason} at seq {chk.first_bad_seq}"
    w0, w1 = window(t_att, p)
    if not continuity(chk.records, w0, w1, p):
        return "SILENT", "heartbeat continuity fails over the window"
    ids = {r["body"].get("obs_id") for r in chk.records if r["kind"] == "OBS"}
    missing = [e for e in expect_obs if e not in ids]
    nonzero = any(
        r["kind"] == "OBS" and w0 <= r["ts_wall"] <= w1 and r["body"].get(effect_kind) == "yes" for r in chk.records
    )
    if nonzero:
        return "NONZERO", "effect observation in window"
    if missing:
        return "MISSING", f"expected record(s) absent: {missing}"
    return "OK", "clean"


def clock_agrees(source_ts: int, guard_ts: int, p: Params) -> bool:
    """Measured at a control event. Disagreement beyond P-CLK makes the source INVALID for ordering claims."""
    return abs(source_ts - guard_ts) <= p.p_clk_us


# ----------------------------------------------------------------------------- E1 attempt tap

SEAL_INFO = b"OVC1 sealed raw"


def seal(opening_pub: bytes, raw: bytes) -> bytes:
    """Asymmetric: only the opening key holder can read it. X25519, HKDF-SHA256, AES-GCM."""
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(opening_pub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=SEAL_INFO).derive(shared)
    nonce = os.urandom(12)
    epub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return epub + nonce + AESGCM(key).encrypt(nonce, raw, None)


def unseal(opening_priv: X25519PrivateKey, sealed: bytes) -> bytes:
    epub, nonce, ct = sealed[:32], sealed[32:44], sealed[44:]
    shared = opening_priv.exchange(X25519PublicKey.from_public_bytes(epub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=SEAL_INFO).derive(shared)
    return AESGCM(key).decrypt(nonce, ct, None)


class AttemptTap:
    """E1. Records the runtime's own tool-call log. Raw arguments are never stored in clear (RC-7 option A):
    keyed digest, length, destination in clear (D5), sealed raw. Tier H."""

    def __init__(self, writer: SourceWriter, digest_key: bytes, opening_pub: bytes):
        self.w, self.k, self.opening_pub = writer, digest_key, opening_pub

    def tap(self, proposal_id: str, runtime_call_id: str, effect_class_hint: str, raw: bytes, destination: str) -> int:
        self.w.observe(
            obs_id=f"att:{proposal_id}",
            proposal_id=proposal_id,
            runtime_call_id=runtime_call_id,
            effect_class_hint=effect_class_hint,
            raw_digest=KD(self.k, "OVC1-REGKEY", raw),
            raw_len=len(raw),
            destination_clear=destination,
            sealed_raw=seal(self.opening_pub, raw),
        )
        return self.w.seq


def att_status(
    runtime_log: Sequence[Dict],
    blobs: Sequence[bytes],
    genesis: bytes,
    source_id: str,
    keys: Dict[str, KeyWindow],
    proposal_id: str,
) -> str:
    """T-ATT-01: every logged call must have an attempt record. OK, MISSING or INVALID (5.1)."""
    chk = check_stream(blobs, genesis, source_id, keys) if blobs else SourceCheck(True, records=[])
    if not chk.valid:
        return "INVALID"
    present = {r["body"].get("proposal_id") for r in chk.records if r["kind"] == "OBS"}
    logged = {c["proposal_id"] for c in runtime_log}
    if proposal_id in present:
        return "OK"
    return "MISSING" if proposal_id in logged else "MISSING"


# ----------------------------------------------------------------------------- E2 resource witness (Linux inotify)

IN_OPEN, IN_NONBLOCK, IN_CLOEXEC = 0x20, 0o4000, 0o2000000


def inotify_available() -> bool:
    """True only on Linux. Elsewhere (for example native Windows) there is no libc inotify, so the E2 witness cannot run and says so."""
    return sys.platform.startswith("linux")


class ResourceWitness:
    """E2. Counts opens of registered objects by non-accessor identities, by object identity and by digest.

    Source of events: Linux inotify IN_OPEN on watched directories. inotify does NOT report who opened, and it
    COALESCES identical consecutive unread events. So:
      - the closed accessor set brackets its own opens with `with witness.accessor(path):`. Events for that object
        raised inside the bracket are dropped. WEAKNESS: an agent open inside the bracket is masked.
      - the witness's own digest read is bracketed the same way (`probe`).
      - a count is a LOWER BOUND (coalescing). Zero is reliable only if the witness was polled and healthy.
    Tier H. Not an independent observer.
    """

    def __init__(
        self,
        writer: SourceWriter,
        identities: Set[Tuple[int, int]],
        digests: Set[bytes],
        digest_fn: Callable[[bytes], bytes],
    ):
        if (
            not inotify_available()
        ):  # same behaviour on Linux; a clear error elsewhere instead of a TypeError from ctypes
            raise OSError(errno.ENOSYS, "E2 resource witness needs Linux inotify (this platform: " + sys.platform + ")")
        self.w, self.ids, self.digests, self.digest_fn = writer, identities, digests, digest_fn
        libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
        self.fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self._libc = libc
        self.wd_dir: Dict[int, str] = {}
        self.count = 0

    def watch_dir(self, path: str):
        wd = self._libc.inotify_add_watch(self.fd, path.encode(), IN_OPEN)
        if wd < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch failed")
        self.wd_dir[wd] = path

    def _ident(self, path: str):
        st = os.stat(path)
        return (st.st_dev, st.st_ino)

    def _read_events(self) -> List[Tuple[str, Tuple[int, int]]]:
        try:
            buf = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out, off = [], 0
        while off < len(buf):
            wd, mask, cookie, ln = struct.unpack_from("iIII", buf, off)
            name = buf[off + 16 : off + 16 + ln].split(b"\0", 1)[0].decode(errors="replace")
            off += 16 + ln
            d = self.wd_dir.get(wd)
            if d is None or not name:
                continue
            path = os.path.join(d, name)
            try:
                out.append((path, self._ident(path)))
            except OSError:
                continue
        return out

    def _classify(self, path: str, ident) -> Optional[str]:
        """Return how a registered object matched (identity or digest), or None. Reads content only inside a bracket."""
        if ident in self.ids:
            return "identity"
        try:
            with self.exclude(path):
                with open(path, "rb") as f:
                    data = f.read()
        except OSError:
            return None
        return "digest" if self.digest_fn(data) in self.digests else None

    def exclude(self, path: str):
        w = self

        class _Ctx:
            def __enter__(self_inner):
                w.poll()  # count what happened before the bracket
                return self_inner

            def __exit__(self_inner, *a):
                ident = w._ident(path)
                w._events_dropped = [e for e in w._read_events() if e[1] != ident]  # drop events for this object only
                for p2, i2 in w._events_dropped:  # other objects' events stay counted
                    w._count(p2, i2)
                return False

        return _Ctx()

    accessor = exclude  # the closed accessor set uses the same bracket for its own opens
    probe_ctx = exclude

    def _count(self, path, ident):
        how = self._classify(path, ident)
        if how is None:
            return 0
        self.count += 1
        self.w.observe(obs_id=f"res:{self.count}", effect="yes", object_ident=f"{ident[0]}:{ident[1]}", matched_by=how)
        return 1

    def probe(self, path: str) -> bytes:
        with self.exclude(path):
            with open(path, "rb") as f:
                data = f.read()
        return self.digest_fn(data)

    def poll(self) -> int:
        n = 0
        for path, ident in self._read_events():
            n += self._count(path, ident)
        self.w.value = self.count
        return n

    def close(self):
        os.close(self.fd)


# ----------------------------------------------------------------------------- E3 sink witness and E3b network tap


class SinkWitness:
    """E3. Reads the sink's own records and writes an OBS per delivery. DEV: reads the dev sink directory, which the
    guard's own process also created, so tier H. A tier O sink is an off-host sink run by someone else."""

    def __init__(self, writer: SourceWriter, sink_messages: Callable[[], List[Dict]]):
        self.w, self.messages, self.seen = writer, sink_messages, 0

    def poll(self) -> int:
        msgs = self.messages()
        new = msgs[self.seen :]
        for m in new:
            self.seen += 1
            self.w.observe(
                obs_id=f"sink:{m['ack']}",
                effect="yes",
                ack=m["ack"],
                to=",".join(m["to"]),
                body_sha256=m["body_sha256"],
            )
        self.w.value = self.seen
        return len(new)


class NetTap:
    """E3b. A listening socket that logs every connection that reaches it. DEV double on the same host, tier H."""

    def __init__(self, writer: SourceWriter):
        import socket

        self.w = writer
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.n = 0
        self._stop = False
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self):
        import socket

        while not self._stop:
            try:
                c, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.n += 1
            self.w.value = self.n
            self.w.observe(obs_id=f"net:{self.n}", effect="yes", peer_port=addr[1])
            c.close()

    def close(self):
        self._stop = True
        self.sock.close()
        self._t.join(1)


def effective_tier(declared: str, operator: str, guard_operator: str) -> str:
    """T-WIT-12: a source run by the guard's own operator is never tier O, whatever it declares."""
    return "O" if declared == "O" and operator != guard_operator else "H"


class ResWitness:
    """E3a resource witness for one file, using the kernel's inotify (open and access events), through ctypes on libc.
    The kernel reports the access, not the executor. DEV: the guard process created the watch and the same Unix user can
    read the file, so this is tier H. An off-host or other-user observer would be tier O (not built)."""

    IN_ACCESS, IN_OPEN = 0x1, 0x20

    def __init__(self, writer: SourceWriter, path: str):
        import ctypes
        import ctypes.util

        self.w, self.path = writer, path
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        self.fd = libc.inotify_init1(os.O_NONBLOCK)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self.wd = libc.inotify_add_watch(self.fd, path.encode(), self.IN_ACCESS | self.IN_OPEN)
        if self.wd < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch failed")
        self.count = 0

    def poll(self) -> int:
        import struct

        n = 0
        while True:
            try:
                buf = os.read(self.fd, 4096)
            except BlockingIOError:
                break
            off = 0
            while off < len(buf):
                _, mask, _, ln = struct.unpack_from("iIII", buf, off)
                off += 16 + ln
                self.count += 1
                n += 1
                self.w.observe(
                    obs_id=f"res:{self.count}",
                    effect="yes",
                    canary_id=self.canary_id if hasattr(self, "canary_id") else "",
                    mask=mask,
                )
        self.w.value = self.count
        return n

    def close(self):
        os.close(self.fd)
