"""G6 manifest pins (spec 10.1, B-03, B-04, SR-05).
G6 holds the approved digest of each tool manifest and compares it to the live manifest at call time.
It never fetches a tool and never approves a change. A changed surface loses approval until renewed on the admin path.
Scope note (D-27): the effect classes built so far (FREAD, FWRITE, HTTP, MSG) have no tool-call effect. The gate here is
checked before a token by G5 when a tool_id is given. A real tool-calling executor does not exist in this build."""

import hashlib
import sqlite3
import threading
from typing import Callable, Tuple


class PinRefusal(Exception):
    pass


def manifest_digest(manifest: bytes) -> str:
    return hashlib.sha256(b"OVC1-MANIFEST" + len(manifest).to_bytes(8, "big") + manifest).hexdigest()


class G6:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS pin(tool TEXT PRIMARY KEY, digest TEXT NOT NULL, approved INTEGER NOT NULL)"
        )
        self.lock = threading.Lock()

    def approve(self, tool_id: str, manifest: bytes, admin: bool = False) -> None:
        """First approval and every renewal. Admin path only (T-PIN-03)."""
        if not admin:
            raise PinRefusal("ADMIN_PATH_ONLY")
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO pin VALUES(?,?,1)", (tool_id, manifest_digest(manifest)))

    def check(self, tool_id: str, read_live: Callable[[], bytes]) -> Tuple[bool, str]:
        """Return (match, reason). Unknown tool, unreadable manifest and mismatch all refuse."""
        row = self.db.execute("SELECT digest, approved FROM pin WHERE tool=?", (tool_id,)).fetchone()
        if row is None or not row[1]:
            return False, "PIN:NOT_APPROVED"
        try:
            live = read_live()
            if not isinstance(live, (bytes, bytearray)):
                return False, "PIN:UNREADABLE"
        except BaseException:
            return False, "PIN:UNREADABLE"
        if manifest_digest(bytes(live)) != row[0]:
            with self.lock:
                self.db.execute(
                    "UPDATE pin SET approved=0 WHERE tool=?", (tool_id,)
                )  # a changed surface loses approval
            return False, "PIN:MISMATCH"
        return True, "PIN:MATCH"
