"""Recorder: M2 STUB for G8. Durable append-only records with an acknowledgement.

NOT the audit chain: no hash linking, no signatures, no ticks, no anchors. Milestone 3 replaces it.
It exists so that G5 and G7 can be tested against the write-then-acknowledge ordering (W-2).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Dict, List, Optional


class RecorderDown(Exception):
    pass


def _enc(o):
    if isinstance(o, (bytes, bytearray)):
        return {"$b": bytes(o).hex()}
    raise TypeError(type(o))


def _dec(d):
    return bytes.fromhex(d["$b"]) if "$b" in d else d


class Recorder:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS rec(seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)")
        self.up = True
        self._lock = threading.Lock()
        self.observers: List = []  # test hooks: called with (seq, record) after the durable write

    def append(self, rec: Dict) -> int:
        """Return the seq only after the write is durable. Raises RecorderDown when no ack is possible."""
        if not self.up:
            raise RecorderDown("no durable acknowledgement")
        with self._lock:
            cur = self.db.execute("INSERT INTO rec(body) VALUES (?)", (json.dumps(rec, default=_enc, sort_keys=True),))
            seq = cur.lastrowid
        for o in self.observers:
            o(seq, rec)
        return seq

    def get(self, seq: int) -> Optional[Dict]:
        if not self.up:
            raise RecorderDown("unreadable")
        row = self.db.execute("SELECT body FROM rec WHERE seq=?", (seq,)).fetchone()
        return json.loads(row[0], object_hook=_dec) if row else None

    def all(self) -> List[Dict]:
        return [
            json.loads(b, object_hook=_dec) | {"seq": s}
            for s, b in self.db.execute("SELECT seq, body FROM rec ORDER BY seq")
        ]

    def find(self, **kw) -> List[Dict]:
        return [r for r in self.all() if all(r.get(k) == v for k, v in kw.items())]
