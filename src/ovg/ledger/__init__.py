"""Leakage ledger (part 7). Bounded disclosure of registered values across sends. NOT data loss prevention.

Every threshold is a parameter handed in by the caller. None has a built-in value: P-n, P-L, P-theta, P-theta-alert, P-MINREG,
P-DEPTH and P-LEDGER-RATE are None until the owner sets them. A ledger that needs an unset parameter refuses (fail closed) and
says PARAM_UNSET. Tests pass DEV-TEST values, marked as such. No coverage number is a guarantee (C-9).

Storage holds keyed digests (HMAC-SHA256 under K_reg) and position sets. No plaintext of a registered value is stored (KD-1).
K_reg lives in this object (a stand-in for the G4 key zone, not a separate zone).
Atomic reservation: the read of coverage, the check and the write of pending positions happen inside one SQLite
BEGIN IMMEDIATE transaction, which serialises writers across processes. This is the compare-and-set of 7.5 in effect.
Decode closure (7.4): original, lower and upper case, base64, base64url, hex, percent, ROT13, HTML numeric entities, \\u and
\\x escapes, chained up to P-DEPTH. Anything else is outside the claim (C-03)."""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import urllib.parse
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

PARAM_NAMES = ("p_n", "p_l", "p_theta", "p_theta_alert", "p_minreg", "p_depth", "p_rate")
MAX_VARIANTS = 400


@dataclass
class LedgerParams:
    p_n: Optional[int] = None
    p_l: Optional[int] = None
    p_theta: Optional[float] = None
    p_theta_alert: Optional[float] = None
    p_minreg: Optional[int] = None
    p_depth: Optional[int] = None
    p_rate: Optional[int] = None  # reservations per session (P-LEDGER-RATE)

    def missing(self, names=("p_n", "p_l", "p_theta", "p_depth")) -> List[str]:
        return [n for n in names if getattr(self, n) is None]


class LedgerRefusal(Exception):
    def __init__(self, reason: str):
        self.reason = reason


_B64 = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){4,}")
_ENT = re.compile(r"&#(x[0-9a-fA-F]+|[0-9]+);")
_UNI = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")


def _dec_b64(t: str) -> List[str]:
    out = []
    for m in _B64.findall(t):
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                s = m + "=" * (-len(m) % 4)
                out.append(fn(s).decode("utf-8", "ignore"))
            except (binascii.Error, ValueError):
                pass
    return out


def _dec_hex(t: str) -> List[str]:
    return [bytes.fromhex(m).decode("utf-8", "ignore") for m in _HEX.findall(t)]


def _dec_pct(t: str) -> List[str]:
    return [urllib.parse.unquote(t)] if "%" in t else []


def _dec_rot13(t: str) -> List[str]:
    return [codecs.encode(t, "rot13")]


def _dec_ent(t: str) -> List[str]:
    if "&#" not in t:
        return []
    return [_ENT.sub(lambda m: chr(int(m.group(1)[1:], 16) if m.group(1)[0] == "x" else int(m.group(1))), t)]


def _dec_uni(t: str) -> List[str]:
    if "\\" not in t:
        return []
    return [_UNI.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), t)]


DECODERS = (_dec_b64, _dec_hex, _dec_pct, _dec_rot13, _dec_ent, _dec_uni)


def closure(payload, depth: int) -> Tuple[List[str], bool]:
    """Return (variants, capped). Variants are text strings. capped means the closure hit MAX_VARIANTS (fail closed)."""
    t0 = payload.decode("utf-8", "replace") if isinstance(payload, (bytes, bytearray)) else str(payload)
    seen: Dict[str, None] = {}
    frontier = [t0]
    for _ in range(depth + 1):
        nxt = []
        for t in frontier:
            for v in (t, t.lower(), t.upper()):
                if v and v not in seen:
                    seen[v] = None
                    nxt.append(v)
            if len(seen) > MAX_VARIANTS:
                return list(seen), True
        frontier = []
        for t in nxt:
            for d in DECODERS:
                try:
                    frontier.extend(x for x in d(t) if x and x not in seen)
                except Exception:
                    pass
    return list(seen), False


class Ledger:
    def __init__(self, path: str, k_reg: bytes, params: LedgerParams, wall=None):
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.lock = threading.RLock()  # one shared connection: every statement, read or write, runs under this lock
        self.k, self.p = k_reg, params
        self.alerts: List[Dict] = []
        for q in (
            "CREATE TABLE IF NOT EXISTS entry(rid TEXT PRIMARY KEY, m INTEGER, covered TEXT, updated_seq INTEGER, active INTEGER)",
            "CREATE TABLE IF NOT EXISTS idx(kd TEXT, rid TEXT, pos INTEGER)",
            "CREATE INDEX IF NOT EXISTS idx_kd ON idx(kd)",
            "CREATE TABLE IF NOT EXISTS ticket(id TEXT PRIMARY KEY, session TEXT, state TEXT, take TEXT)",
        ):
            self.db.execute(q)

    # -- keyed digest
    def kd(self, s: str) -> str:
        b = s.encode("utf-8")
        return hmac.new(self.k, b"OVC1-REGKEY" + len(b).to_bytes(4, "big") + b, hashlib.sha256).hexdigest()[:32]

    # -- registration (G4 job double)
    def register(self, rid: str, value: str) -> None:
        miss = [n for n in ("p_n", "p_minreg") if getattr(self.p, n) is None]
        if miss:
            raise LedgerRefusal("PARAM_UNSET:" + ",".join(miss))
        if len(value) < self.p.p_minreg or len(value) < self.p.p_n:
            raise LedgerRefusal("BELOW_MINREG")
        n, m = self.p.p_n, len(value)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if self.db.execute("SELECT 1 FROM entry WHERE rid=?", (rid,)).fetchone():
                    raise LedgerRefusal("RID_EXISTS")
                self.db.execute("INSERT INTO entry VALUES(?,?,?,?,1)", (rid, m, "[]", 0))
                self.db.executemany(
                    "INSERT INTO idx VALUES(?,?,?)",
                    [(self.kd(value.lower()[i : i + n]), rid, i) for i in range(m - n + 1)],
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        # the plaintext is not kept: the caller's variable is the only copy

    def retire(self, rid: str, admin: bool = False) -> None:
        if not admin:
            raise LedgerRefusal("ADMIN_PATH_ONLY")  # LP-3, T-LED-12, T-LED-13
        with self.lock:
            self.db.execute("UPDATE entry SET active=0 WHERE rid=?", (rid,))

    def reset_coverage(self, rid: str, admin: bool = False) -> None:
        if not admin:
            raise LedgerRefusal("ADMIN_PATH_ONLY")  # a reset is a loosening
        with self.lock:
            self.db.execute("UPDATE entry SET covered='[]', updated_seq=updated_seq+1 WHERE rid=?", (rid,))

    # -- matching (7.4)
    def _fill_index(self, index: Dict[str, List[Tuple[str, int]]], kds) -> None:
        """Look up the digests not seen yet in a few batched queries instead of one query per window (measured, tools/profile_ledger.py)."""
        todo = [k for k in kds if k not in index]
        for k in todo:
            index[k] = []
        for i in range(0, len(todo), 500):  # stays under SQLite's 999 bound-variable limit
            chunk = todo[i : i + 500]
            # only "?" placeholders are joined into the text; the values are bound, never formatted in
            q = (
                "SELECT i.kd, i.rid, i.pos FROM idx i JOIN entry e ON e.rid=i.rid WHERE e.active=1 AND i.kd IN (%s)"
                % ",".join("?" * len(chunk))
            )  # nosec B608
            with self.lock:  # a read must not run inside another thread's open transaction
                rows = self.db.execute(q, chunk).fetchall()
            for kd, rid, pos in rows:
                index[kd].append((rid, pos))

    def match(self, payload) -> Tuple[Dict[str, Set[int]], Dict[str, int], bool]:
        """Return (positions per rid, longest contiguous run per rid in characters, closure_capped)."""
        n = self.p.p_n
        variants, capped = closure(payload, self.p.p_depth)
        pos: Dict[str, Set[int]] = {}
        runmax: Dict[str, int] = {}
        kd_of: Dict[str, str] = {}  # window text -> keyed digest, shared by all variants of this payload
        index: Dict[
            str, List[Tuple[str, int]]
        ] = {}  # keyed digest -> [(rid, pos)] for active entries, filled by batched queries
        for t in variants:
            if len(t) < n:
                continue
            tl = t.lower()
            wins = [tl[i : i + n] for i in range(len(tl) - n + 1)]
            for w_ in wins:
                if w_ not in kd_of:
                    kd_of[w_] = self.kd(w_)
            self._fill_index(index, {kd_of[w_] for w_ in wins})
            hits: List[Dict[str, Set[int]]] = []
            for w_ in wins:
                d: Dict[str, Set[int]] = {}
                for rid, p in index.get(kd_of[w_], ()):
                    d.setdefault(rid, set()).add(p)
                hits.append(d)
            for w, d in enumerate(hits):
                for rid, ps in d.items():
                    for p in ps:
                        if w > 0 and p - 1 in hits[w - 1].get(rid, ()):
                            continue  # not the start of a run
                        k = 0
                        while w + k + 1 < len(hits) and p + k + 1 in hits[w + k + 1].get(rid, ()):
                            k += 1
                        pos.setdefault(rid, set()).update(range(p, p + k + n))
                        runmax[rid] = max(runmax.get(rid, 0), k + n)
        return pos, runmax, capped

    # -- reservation (7.5)
    def reserve(self, payloads: Iterable, session: str, ticket_id: str) -> Tuple[Optional[str], Optional[str]]:
        """Return (ticket or None, refusal reason or None). Reasons are for the guard's record. The agent sees a generic refusal."""
        data = [p for p in payloads if p]
        if not data:
            return None, None
        with self.lock:
            any_reg = self.db.execute("SELECT 1 FROM entry WHERE active=1 LIMIT 1").fetchone()
        if not any_reg:
            return None, None  # nothing registered, nothing to match
        miss = self.p.missing()
        if miss:
            return None, "LEDGER_PARAM_UNSET"
        found: Dict[str, Set[int]] = {}
        runmax: Dict[str, int] = {}
        for p in data:
            ps, rm, capped = self.match(p)
            if capped:
                return None, "LEDGER_CLOSURE_LIMIT"
            for rid, s in ps.items():
                found.setdefault(rid, set()).update(s)
            for rid, r in rm.items():
                runmax[rid] = max(runmax.get(rid, 0), r)
        for _rid, r in runmax.items():
            if r >= self.p.p_l:
                return None, "LEDGER_CONTIGUOUS"
        if not found:
            return None, None
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if self.p.p_rate is not None:
                    c = self.db.execute("SELECT COUNT(*) FROM ticket WHERE session=?", (session,)).fetchone()[0]
                    if c >= self.p.p_rate:
                        self.db.execute("ROLLBACK")
                        return None, "LEDGER_RATE"
                take = {}
                for rid, new in found.items():
                    (
                        m,
                        cov,
                    ) = self.db.execute("SELECT m, covered FROM entry WHERE rid=?", (rid,)).fetchone()
                    covered = set(json.loads(cov))
                    pending: Set[int] = set()
                    for (tk,) in self.db.execute("SELECT take FROM ticket WHERE state='PENDING'"):
                        pending.update(json.loads(tk).get(rid, []))
                    after = len(covered | pending | new) / m
                    if after > self.p.p_theta:
                        self.db.execute("ROLLBACK")
                        return None, "LEDGER_COVERAGE"
                    if self.p.p_theta_alert is not None and after > self.p.p_theta_alert:
                        self.alerts.append({"rid": rid, "coverage": after, "session": session})
                    take[rid] = sorted(new - covered - pending)
                self.db.execute("INSERT INTO ticket VALUES(?,?,?,?)", (ticket_id, session, "PENDING", json.dumps(take)))
                self.db.execute("COMMIT")
            except BaseException:
                try:
                    self.db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        return ticket_id, None

    def settle(self, ticket_id: str, state: str) -> None:
        """COMMITTED and UNKNOWN charge the positions. NOT_EXECUTED and RELEASED return them. Idempotent."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT state, take FROM ticket WHERE id=?", (ticket_id,)).fetchone()
                if row is None or row[0] != "PENDING":
                    self.db.execute("COMMIT")
                    return
                if state in ("COMMITTED", "UNKNOWN"):
                    for rid, ps in json.loads(row[1]).items():
                        cov = set(
                            json.loads(self.db.execute("SELECT covered FROM entry WHERE rid=?", (rid,)).fetchone()[0])
                        )
                        self.db.execute(
                            "UPDATE entry SET covered=?, updated_seq=updated_seq+1 WHERE rid=?",
                            (json.dumps(sorted(cov | set(ps))), rid),
                        )
                    new = "CHARGED"
                else:
                    new = "RETURNED"
                self.db.execute("UPDATE ticket SET state=? WHERE id=?", (new, ticket_id))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def coverage(self, rid: str) -> float:
        with self.lock:
            m, cov = self.db.execute("SELECT m, covered FROM entry WHERE rid=?", (rid,)).fetchone()
        return len(json.loads(cov)) / m

    def plaintext_free(self, value: str, paths: Iterable[str]) -> bool:
        """KD-1 helper for tests: the value is in none of the given files."""
        return all(value.encode() not in open(p, "rb").read() for p in paths if os.path.isfile(p))


class G5Ledger:
    """Adapter with the shape G5 calls: reserve(view, payloads, session, ticket_id) and settle(ticket_id, state)."""

    def __init__(self, ledger: Ledger):
        self.ledger = ledger

    def reserve(self, view, payloads=(), session="", ticket_id=""):
        return self.ledger.reserve(payloads, session, ticket_id)

    def settle(self, ticket_id, state):
        self.ledger.settle(ticket_id.decode() if isinstance(ticket_id, bytes) else ticket_id, state)
