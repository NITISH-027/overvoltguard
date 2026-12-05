"""Admin path and direction classifier (spec 6.4, 8, A.14). D-34.
BUILT at unit level, tier H, same author: a change record with states PROPOSED, NOTIFIED, CONFIRMED, DELAY_ELAPSED, APPLIED, REJECTED;
a direction classifier that calls TIGHTEN only for a closed shape and treats everything else as LOOSEN (UNKNOWN counts as LOOSEN);
two credential classes (proposal, admin); each change id applies once; a freeze switch that unfreezes only by the sequence.
NOT BUILT: a real second device, a real notice channel (a callable stub is used), separation from the agent zone (the credential check
is only a check here), custodian recovery (FR-15), wiring into the service. The delay is a parameter; None means unset and nothing
loosening can apply. Tests use a DEV-TEST delay, marked, which is not a guarantee."""

from __future__ import annotations

import hmac
import threading
from typing import Callable, Dict, Optional

TIGHTEN, LOOSEN, UNKNOWN = "TIGHTEN", "LOOSEN", "UNKNOWN"
# closed list: kind -> (op, allowed keys). Anything else is not provably tightening.
_TIGHT = {
    ("secret", "register"): {"kind", "op", "ref"},
    ("directory", "demote"): {"kind", "op", "pid"},
    ("deny", "add"): {"kind", "op", "target"},
    ("freeze", "on"): {"kind", "op"},
}


def classify(change) -> str:
    """TIGHTEN only for an exact closed shape. Extra keys, wildcards, non-string values, unknown kinds -> LOOSEN."""
    try:
        if not isinstance(change, dict):
            return LOOSEN
        allowed = _TIGHT.get((change.get("kind"), change.get("op")))
        if allowed is None or set(change) != allowed:
            return LOOSEN
        for k, v in change.items():
            if not isinstance(v, str) or not v:
                return LOOSEN
            if k in ("target", "pid", "ref") and any(c in v for c in "*?[]{}|,; \n"):
                return LOOSEN
        return TIGHTEN
    except Exception:
        return LOOSEN


class AdminRefusal(Exception):
    pass


class Admin:
    def __init__(
        self,
        admin_cred: bytes,
        proposal_cred: bytes,
        delay: Optional[int],
        notify: Callable[[dict], bool],
        now: Callable[[], int],
        apply: Callable[[dict], None],
    ):
        self._a, self._p, self.delay, self.notify, self.now, self._apply = (
            admin_cred,
            proposal_cred,
            delay,
            notify,
            now,
            apply,
        )
        self.ch: Dict[str, dict] = {}
        self.done = set()
        self.frozen = False
        self.lock = threading.Lock()

    def _is_admin(self, c):
        return isinstance(c, bytes) and hmac.compare_digest(c, self._a)

    def _is_prop(self, c):
        return isinstance(c, bytes) and (hmac.compare_digest(c, self._p) or self._is_admin(c))

    def propose(self, cred, cid: str, change: dict, device: str):
        with self.lock:
            if not self._is_prop(cred):
                raise AdminRefusal("NO_CREDENTIAL")
            if cid in self.ch or cid in self.done:
                raise AdminRefusal("REPLAY")
            d = classify(change)
            rec = {"id": cid, "change": change, "direction": d, "state": "PROPOSED", "device": device, "t_notice": None}
            self.ch[cid] = rec
            if d == TIGHTEN and cred is not None:
                # tightening applies at once; the record keeps the direction. A proposal credential may tighten.
                self._finish(rec)
            return dict(rec)

    def _finish(self, rec):
        self._apply(rec["change"])
        rec["state"] = "APPLIED"
        self.done.add(rec["id"])
        self.ch.pop(rec["id"], None)

    def send_notice(self, cred, cid):
        with self.lock:
            if not self._is_admin(cred):
                raise AdminRefusal("NO_ADMIN")
            rec = self.ch.get(cid) or self._missing()
            ok = False
            try:
                ok = bool(self.notify({"id": cid, "direction": rec["direction"]}))
            except Exception:
                ok = False
            if ok:
                rec["state"], rec["t_notice"] = "NOTIFIED", self.now()
            else:
                rec["state"], rec["t_notice"] = (
                    "PROPOSED",
                    None,
                )  # FR-16: stays pending, the delay restarts at the next delivered notice
            return ok

    def _missing(self):
        raise AdminRefusal("UNKNOWN_CHANGE")

    def confirm(self, cred, cid, device: str):
        with self.lock:
            if not self._is_admin(cred):
                raise AdminRefusal("NO_ADMIN")
            rec = self.ch.get(cid) or self._missing()
            if rec["state"] != "NOTIFIED":
                raise AdminRefusal("NOT_NOTIFIED")
            if device == rec["device"]:
                raise AdminRefusal("SAME_DEVICE")
            rec["state"] = "CONFIRMED"

    def apply(self, cred, cid):
        with self.lock:
            if not self._is_admin(cred):
                raise AdminRefusal("NO_ADMIN")
            if cid in self.done:
                raise AdminRefusal("REPLAY")
            rec = self.ch.get(cid) or self._missing()
            if rec["state"] != "CONFIRMED":
                raise AdminRefusal("SEQUENCE_INCOMPLETE:" + rec["state"])
            if self.delay is None:
                raise AdminRefusal("DELAY_UNSET")
            if self.now() - rec["t_notice"] < self.delay:
                raise AdminRefusal("DELAY_NOT_ELAPSED")
            self._finish(rec)

    def freeze(self, cred):
        with self.lock:
            if not self._is_prop(cred):
                raise AdminRefusal("NO_CREDENTIAL")
            self.frozen = True

    def allow_effects(self) -> bool:
        return not self.frozen

    def unfreeze(self, cred, cid):
        """Unfreeze is a loosening: only through a CONFIRMED, delay-elapsed change {kind: freeze, op: off}."""
        with self.lock:
            if not self._is_admin(cred):
                raise AdminRefusal("NO_ADMIN")
            rec = self.ch.get(cid) or self._missing()
            if rec["change"] != {"kind": "freeze", "op": "off"}:
                raise AdminRefusal("NOT_AN_UNFREEZE")
            if rec["state"] != "CONFIRMED" or self.delay is None or self.now() - rec["t_notice"] < self.delay:
                raise AdminRefusal("SEQUENCE_INCOMPLETE")
            self.frozen = False
            rec["state"] = "APPLIED"
            self.done.add(cid)
            self.ch.pop(cid)
