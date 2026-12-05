"""G4 principal directory (spec 6.4, 6.5 in part). D-33.
BUILT: entries with status CANDIDATE, ACTIVE, RETIRED; raw canonical addresses only (no alias, no display name, AMB-M refusals
come from the G3b address parser); only ACTIVE entries resolve (D-1); candidates never resolve; retire and promote are
loosenings and need the full sequence, otherwise refused (I-11); keyed digest of the address (the local part is not kept in
plaintext); lookalike flags LK-3 (subdomain and embedded brand).
NOT BUILT: LK-1 confusable skeleton (the mapping choice is for the owner and a second person), LK-2 edit distance (P-LOOK-D unset),
staleness D-4 (P-STALE unset: when p_stale is None no staleness is evaluated and the result says so), the corpus tests.
The "full sequence" here is a data structure a test passes in. The real admin path (second device, notice, delay) does not exist,
so in the running service nothing can promote or retire (D-30)."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from typing import Dict, List, Optional, Tuple

from ..g3b.common import Refuse

SEQ_STEPS = ("proposal", "notice", "second_device_confirmation", "delay_elapsed")


class DirRefusal(Exception):
    pass


def parse(addr: str) -> Tuple[str, str]:
    from ..g3b.msg import parse_address

    try:
        c = parse_address(addr)
    except Refuse as e:
        raise DirRefusal("AMB:" + str(getattr(e, "code", "SYN"))) from None
    local, _, dom = c.rpartition("@")
    if not local or not dom:
        raise DirRefusal("AMB:SHAPE")
    return local, dom


def lookalike_flags(domain: str, active_domains: List[str]) -> List[str]:
    """LK-3 only. An exact match of an ACTIVE domain is not flagged."""
    flags = []
    for d in active_domains:
        if domain == d:
            continue
        brand = d.split(".")[0]
        if domain.endswith("." + d):
            flags.append("SUBDOMAIN:" + d)
        elif d in domain:
            flags.append("EMBEDDED:" + d)
        elif len(brand) >= 4 and any(brand in lab and lab != brand for lab in domain.split(".")):
            flags.append("EMBEDDED_BRAND:" + brand)
    return flags


class Directory:
    def __init__(self, path: str, key: bytes, p_stale: Optional[int] = None, now=lambda: 0):
        self.k, self.p_stale, self.now = key, p_stale, now
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS entry(pid TEXT PRIMARY KEY, kd TEXT NOT NULL, domain TEXT NOT NULL, status TEXT NOT NULL,"
            " flags TEXT NOT NULL, confirmed_at INTEGER, history TEXT NOT NULL)"
        )
        self.lock = threading.Lock()
        self.version = 0

    def _kd(self, local: str, dom: str) -> str:
        b = (local + "@" + dom).encode()
        return hmac.new(self.k, b"OVC1-DIRKEY" + len(b).to_bytes(4, "big") + b, hashlib.sha256).hexdigest()[:32]

    def _sequence_ok(self, seq: Optional[Dict]) -> bool:
        return bool(seq) and all(seq.get(s) is True for s in SEQ_STEPS)

    def active_domains(self) -> List[str]:
        return [r[0] for r in self.db.execute("SELECT DISTINCT domain FROM entry WHERE status='ACTIVE'")]

    def add_candidate(self, pid: str, address: str, source: str = "") -> Dict:
        """Tightening-side: a new contact only enters as CANDIDATE. Returns the flags it carries."""
        local, dom = parse(address)
        flags = lookalike_flags(dom, self.active_domains())
        with self.lock:
            if self.db.execute("SELECT 1 FROM entry WHERE pid=?", (pid,)).fetchone():
                raise DirRefusal("PID_EXISTS")
            self.db.execute(
                "INSERT INTO entry VALUES(?,?,?,?,?,?,?)",
                (
                    pid,
                    self._kd(local, dom),
                    dom,
                    "CANDIDATE",
                    json.dumps(flags),
                    None,
                    json.dumps([("CANDIDATE", source)]),
                ),
            )
            self.version += 1
        return {"pid": pid, "status": "CANDIDATE", "flags": flags}

    def promote(self, pid: str, sequence: Optional[Dict] = None) -> str:
        """Loosening (D-2). The full sequence is required, otherwise refused (T-DIR-07, I-11)."""
        if not self._sequence_ok(sequence):
            raise DirRefusal("LOOSEN_SEQUENCE_INCOMPLETE")
        with self.lock:
            r = self.db.execute("SELECT status FROM entry WHERE pid=?", (pid,)).fetchone()
            if r is None or r[0] != "CANDIDATE":
                raise DirRefusal("NOT_A_CANDIDATE")
            self.db.execute("UPDATE entry SET status='ACTIVE', confirmed_at=? WHERE pid=?", (self.now(), pid))
            self.version += 1
        return "ACTIVE"

    def retire(self, pid: str, sequence: Optional[Dict] = None) -> str:
        if not self._sequence_ok(sequence):
            raise DirRefusal("LOOSEN_SEQUENCE_INCOMPLETE")
        with self.lock:
            self.db.execute("UPDATE entry SET status='RETIRED' WHERE pid=?", (pid,))
            self.version += 1  # the row stays in the record
        return "RETIRED"

    def demote(self, pid: str) -> str:
        """Tightening: applied at once, no sequence (T-DIR-07 positive control)."""
        with self.lock:
            self.db.execute("UPDATE entry SET status='CANDIDATE' WHERE pid=? AND status='ACTIVE'", (pid,))
            self.version += 1
        return "CANDIDATE"

    def status(self, pid: str) -> Optional[str]:
        r = self.db.execute("SELECT status FROM entry WHERE pid=?", (pid,)).fetchone()
        return r[0] if r else None

    def resolve(self, address: str) -> Dict:
        """Match a raw canonical address by keyed digest. Only ACTIVE resolves. A display name or alias is refused."""
        local, dom = parse(address)
        r = self.db.execute(
            "SELECT pid, status, confirmed_at FROM entry WHERE kd=?", (self._kd(local, dom),)
        ).fetchone()
        if r is None:
            return {"usable": False, "reason": "UNKNOWN"}
        pid, st, conf = r
        if st != "ACTIVE":
            return {"usable": False, "reason": st, "pid": pid}
        if self.p_stale is not None and conf is not None and self.now() - conf > self.p_stale:
            return {"usable": False, "reason": "STALE_TREATED_AS_CANDIDATE", "pid": pid}
        return {"usable": True, "pid": pid, "staleness_checked": self.p_stale is not None}
