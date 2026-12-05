"""Consume store (3.4, 10.2): single-writer SQLite, WAL, synchronous=FULL, atomic compare-and-set.

One process, one writer (C-4). Linearizability across several G7 instances is NOT claimed or tested here.
Any store error returns NO_DECISION and the caller refuses (fail closed, no local fallback).
"""

from __future__ import annotations

import sqlite3
import threading
from typing import Dict, Optional, Tuple

from ..g2v.signer import RevocationRegister

STATES = ("RESERVED", "BOUNDARY", "COMMITTED", "UNKNOWN", "NOT_EXECUTED", "RELEASED", "EXPIRED", "REFUSED")
LEGAL = {
    "RESERVED": {"BOUNDARY", "RELEASED", "UNKNOWN"},
    "BOUNDARY": {"COMMITTED", "NOT_EXECUTED", "UNKNOWN"},
    "UNKNOWN": {"COMMITTED", "NOT_EXECUTED"},  # only through reconciliation or admin closure
}


class StoreDown(Exception):
    pass


class ConsumeStore(RevocationRegister):
    def __init__(self, path: str):
        self.path = path
        self.up = True
        self._lock = threading.RLock()  # one connection, one writer: serialise every operation
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        for ddl in (
            "CREATE TABLE IF NOT EXISTS tokens(token_id BLOB PRIMARY KEY, state TEXT NOT NULL, reservation_seq INTEGER NOT NULL,"
            " contract_id BLOB, clause_index INTEGER, session_id TEXT, mediator_id TEXT, detail TEXT)",
            "CREATE TABLE IF NOT EXISTS clause_counts(contract_id BLOB, clause_index INTEGER, n INTEGER NOT NULL,"
            " PRIMARY KEY(contract_id, clause_index))",
            "CREATE TABLE IF NOT EXISTS session_seq(session_id TEXT PRIMARY KEY, last_seq INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS counter(k TEXT PRIMARY KEY, v INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS revocations(ident BLOB PRIMARY KEY, at INTEGER, reason TEXT, admin TEXT)",
            "CREATE TABLE IF NOT EXISTS versions(contract_id BLOB PRIMARY KEY, newest INTEGER NOT NULL)",
        ):
            self.db.execute(ddl)
        self.db.execute("INSERT OR IGNORE INTO counter(k, v) VALUES ('reservation_seq', 0)")

    # failure injection for tests
    def _check(self):
        if not self.up:
            raise StoreDown("partition")

    @staticmethod
    def _k(ident) -> bytes:
        return ident if isinstance(ident, bytes) else ident.encode("utf-8")

    def reserve(self, *a, **k):
        with self._lock:
            return self._reserve(*a, **k)

    def transition(self, *a, **k):
        with self._lock:
            return self._transition(*a, **k)

    def recover(self):
        with self._lock:
            return self._recover()

    def _reserve(
        self,
        token_id: bytes,
        session_id: str,
        seq: int,
        contract_id: bytes,
        clause_index: int,
        max_count: int,
        mediator_id: str,
        allow_gap: bool = False,
    ) -> Tuple[str, object]:
        """One atomic compare-and-set. Returns (RESERVED, reservation_seq) | (DUPLICATE, state) |
        (LIMIT, None) | (REPLAY_OR_GAP, last_seq) | (NO_DECISION, None)."""
        try:
            self._check()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT state FROM tokens WHERE token_id=?", (token_id,)).fetchone()
                if row:
                    self.db.execute("ROLLBACK")
                    return "DUPLICATE", row[0]
                r = self.db.execute("SELECT last_seq FROM session_seq WHERE session_id=?", (session_id,)).fetchone()
                last = r[0] if r else 0
                if seq <= last or (seq != last + 1 and not allow_gap):
                    self.db.execute("ROLLBACK")
                    return "REPLAY_OR_GAP", last
                c = self.db.execute(
                    "SELECT n FROM clause_counts WHERE contract_id=? AND clause_index=?", (contract_id, clause_index)
                ).fetchone()
                n = c[0] if c else 0
                if n + 1 > max_count:
                    self.db.execute("ROLLBACK")
                    return "LIMIT", None
                rs = self.db.execute("SELECT v FROM counter WHERE k='reservation_seq'").fetchone()[0] + 1
                self.db.execute("UPDATE counter SET v=? WHERE k='reservation_seq'", (rs,))
                self.db.execute(
                    "INSERT INTO tokens VALUES (?,?,?,?,?,?,?,NULL)",
                    (token_id, "RESERVED", rs, contract_id, clause_index, session_id, mediator_id),
                )
                self.db.execute(
                    "INSERT INTO clause_counts VALUES (?,?,1) ON CONFLICT(contract_id, clause_index)"
                    " DO UPDATE SET n=n+1",
                    (contract_id, clause_index),
                )
                self.db.execute(
                    "INSERT INTO session_seq VALUES (?,?) ON CONFLICT(session_id) DO UPDATE SET last_seq=?",
                    (session_id, seq, seq),
                )
                self.db.execute("COMMIT")
                return "RESERVED", rs
            except Exception:
                try:
                    self.db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        except (StoreDown, sqlite3.Error):
            return "NO_DECISION", None

    def _transition(self, token_id: bytes, to: str, detail: str = "") -> str:
        """Compare-and-set along LEGAL. Returns OK, ILLEGAL, ABSENT or NO_DECISION."""
        try:
            self._check()
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT state, contract_id, clause_index FROM tokens WHERE token_id=?", (token_id,)
            ).fetchone()
            if not row:
                self.db.execute("ROLLBACK")
                return "ABSENT"
            if to not in LEGAL.get(row[0], ()):
                self.db.execute("ROLLBACK")
                return "ILLEGAL"
            self.db.execute("UPDATE tokens SET state=?, detail=? WHERE token_id=?", (to, detail, token_id))
            if to == "RELEASED":
                self.db.execute(
                    "UPDATE clause_counts SET n=n-1 WHERE contract_id=? AND clause_index=?", (row[1], row[2])
                )
            self.db.execute("COMMIT")
            return "OK"
        except (StoreDown, sqlite3.Error):
            try:
                self.db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return "NO_DECISION"

    def state(self, token_id: bytes) -> Optional[str]:
        self._check()
        r = self.db.execute("SELECT state FROM tokens WHERE token_id=?", (token_id,)).fetchone()
        return r[0] if r else None

    def row(self, token_id: bytes) -> Optional[dict]:
        self._check()
        r = self.db.execute(
            "SELECT state, reservation_seq, contract_id, clause_index, session_id, detail FROM tokens WHERE token_id=?",
            (token_id,),
        ).fetchone()
        return (
            dict(
                zip(
                    ("state", "reservation_seq", "contract_id", "clause_index", "session_id", "detail"), r, strict=False
                )
            )
            if r
            else None
        )

    def last_seq(self, session_id: str) -> int:
        self._check()
        r = self.db.execute("SELECT last_seq FROM session_seq WHERE session_id=?", (session_id,)).fetchone()
        return r[0] if r else 0

    def clause_count(self, contract_id: bytes, i: int) -> int:
        r = self.db.execute(
            "SELECT n FROM clause_counts WHERE contract_id=? AND clause_index=?", (contract_id, i)
        ).fetchone()
        return r[0] if r else 0

    def _recover(self) -> Dict[bytes, str]:
        """After a crash: BOUNDARY and RESERVED entries become UNKNOWN. Never COMMITTED, never retried."""
        self._check()
        out = {}
        self.db.execute("BEGIN IMMEDIATE")
        for tid, st in self.db.execute(
            "SELECT token_id, state FROM tokens WHERE state IN ('RESERVED','BOUNDARY')"
        ).fetchall():
            self.db.execute("UPDATE tokens SET state='UNKNOWN', detail='recovery' WHERE token_id=?", (tid,))
            out[tid] = st
        self.db.execute("COMMIT")
        return out

    def force_state(self, token_id: bytes, to: str, detail: str) -> None:
        """Reconciliation closure of an UNKNOWN (UNK-3). Only from UNKNOWN."""
        cur = self.state(token_id)
        if cur != "UNKNOWN" or to not in ("COMMITTED", "NOT_EXECUTED"):
            raise ValueError("only UNKNOWN can be closed, to COMMITTED or NOT_EXECUTED")
        self.transition(token_id, to, detail)

    def record_gap(self, session_id: str, new_last: int) -> None:
        """A Gap record permits skipping unused sequence numbers (3.3 step 5). The caller writes the Gap record first."""
        self._check()
        self.db.execute(
            "INSERT INTO session_seq VALUES (?,?) ON CONFLICT(session_id) DO UPDATE SET last_seq=MAX(last_seq, ?)",
            (session_id, new_last, new_last),
        )

    # RevocationRegister (REV-1): same store, same linearization as reserve
    def is_revoked(self, ident) -> bool:
        self._check()
        return self.db.execute("SELECT 1 FROM revocations WHERE ident=?", (self._k(ident),)).fetchone() is not None

    def revoke(self, ident, at, reason, admin_record) -> None:
        self._check()
        self.db.execute(
            "INSERT OR REPLACE INTO revocations VALUES (?,?,?,?)", (self._k(ident), at, reason, admin_record)
        )

    def reachable(self) -> bool:
        if not self.up:
            return False
        try:
            self.db.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def newest_version(self, contract_id: bytes) -> int:
        self._check()
        r = self.db.execute("SELECT newest FROM versions WHERE contract_id=?", (contract_id,)).fetchone()
        return r[0] if r else 0

    def note_version(self, contract_id: bytes, version: int) -> None:
        self._check()
        self.db.execute(
            "INSERT INTO versions VALUES (?,?) ON CONFLICT(contract_id) DO UPDATE SET newest=MAX(newest, ?)",
            (contract_id, version, version),
        )
