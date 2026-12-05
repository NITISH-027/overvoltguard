"""G7 mediator (2.8, 3.3, 3.4). Holds public keys only. Six checks, reserve, write, boundary, order, outcome."""

from __future__ import annotations

import os
from typing import Callable, Dict, List, Optional

from ..executors import ExecOrder, Executor, Result
from ..g2v.signer import ENV, Refusal, TokenView, verify_contract
from ..g5.token import TokenError, effect_digest, effect_view, parse_token
from ..g8 import Recorder, RecorderDown
from ..store import ConsumeStore

GENERIC = "REFUSED"  # the only thing the agent ever sees (SR-08)


class Outcome:
    def __init__(self, status: str, reason: str = "", result: Optional[Result] = None, state: Optional[str] = None):
        self.status, self.reason, self.result, self.state = status, reason, result, state

    def __repr__(self):
        return f"Outcome({self.status},{self.reason},{self.state})"


class G7:
    def __init__(
        self,
        g5_public: bytes,
        g2v_root_public: bytes,
        store: ConsumeStore,
        recorder: Recorder,
        executors: Dict[str, Executor],
        now: Callable[[], int],
        p_skew: Optional[int],
        mediator_id: str = "g7-dev",
        rid_of=None,
        ledger=None,
    ):
        self.ledger = ledger
        self.g5_pub, self.root_pub, self.store, self.rec = g5_public, g2v_root_public, store, recorder
        self.executors, self.now, self.skew, self.mid, self.rid_of = executors, now, p_skew, mediator_id, rid_of
        self.fault: Optional[Callable[[str], None]] = None

    def _settle(self, t, state):
        tk = t.get("ledger_ticket")
        if self.ledger is not None and tk is not None:
            self.ledger.settle(tk.decode() if isinstance(tk, bytes) else tk, state)

    def _f(self, name):
        if self.fault:
            self.fault(name)

    def _refuse(self, reason: str, token_id: Optional[bytes] = None, **extra) -> Outcome:
        try:
            self.rec.append(
                {
                    "type": "DECISION",
                    "decision": "REFUSED",
                    "stage": "G7",
                    "reason": reason,
                    "token_id": token_id,
                    **extra,
                }
            )
        except RecorderDown:
            pass
        return Outcome("REFUSED", reason)

    def execute(
        self,
        token_bytes: Optional[bytes],
        canonical: bytes,
        contract_envelope: Optional[bytes],
        tainted_external: bool = True,
        attachments: Optional[Dict[str, bytes]] = None,
    ) -> Outcome:
        if token_bytes is None:
            return self._refuse("NO_TOKEN")
        if contract_envelope is None:
            return self._refuse("NO_CONTRACT")
        if self.skew is None:
            return self._refuse("PARAM_UNSET")
        # V-T 1: signature under the pinned G5 key
        try:
            t = parse_token(token_bytes, self.g5_pub)
        except TokenError as e:
            return self._refuse("TOKEN:" + e.detail)
        tid = t["token_id"]
        now = self.now()
        # V-T 2: expiry
        if now > t["expires_at"] + self.skew:
            return self._refuse("TOKEN_EXPIRED", tid)
        # V-T 3: effect digest equals the digest of the canonical effect G7 holds
        try:
            view = effect_view(canonical)
        except TokenError:
            return self._refuse("SCHEMA", tid)
        if effect_digest(canonical) != t["effect_digest"] or view["class"] != t["effect_class"]:
            return self._refuse("EFFECT_MISMATCH", tid)
        # V-C steps 1 to 11, with the token's fields; count is reserved atomically later
        clause_idx: List[int] = []
        try:
            ENV.parse(contract_envelope)
            tv = TokenView(
                task_id=t["task_id"],
                session_id=t["session_id"],
                contract_hash=t["contract_hash"],
                effect_class=view["class"],
                target=view["target"],
                method=view["method"],
                path_segments=view["path_segments"],
                body_len=view["size"],
            )
            c, h = verify_contract(
                contract_envelope,
                self.root_pub,
                self.store,
                now,
                self.skew,
                token=tv,
                tainted_external=tainted_external,
                count_reserve=lambda cid, i, mx: clause_idx.append((i, mx)) or True,
                rid_of=self.rid_of,
            )
        except Refusal as e:
            return self._refuse("CONTRACT:" + e.code, tid)
        except Exception:
            return self._refuse("CONTRACT:ERR", tid)
        if t["contract_id"] != c["contract_id"] or t["contract_version"] != c["version"]:
            return self._refuse("CONTRACT_MISMATCH", tid)
        # V-T 6: the decision exists in the record, ALLOWED, for this proposal and this token
        try:
            d = self.rec.get(t["decision_seq"])
        except RecorderDown:
            return self._refuse("DECISION_UNREADABLE", tid)
        if (
            not d
            or d.get("type") != "DECISION"
            or d.get("decision") != "ALLOWED"
            or d.get("proposal_id") != t["proposal_id"]
            or d.get("token_id") != tid
            or d.get("effect_digest") != t["effect_digest"]
        ):
            return self._refuse("DECISION_MISMATCH", tid)
        idx, mx = clause_idx[0]
        # reserve (V-T 5 seq check is inside the atomic step)
        st, val = self.store.reserve(tid, t["session_id"], t["seq"], c["contract_id"], idx, mx, self.mid)
        if st == "DUPLICATE":
            # 3.5: never a second execution; the first outcome stays authoritative
            self._refuse("DUPLICATE", tid, state=val)
            return Outcome("REFUSED", "DUPLICATE", state=val)
        if st != "RESERVED":
            return self._refuse(st, tid)  # LIMIT, REPLAY_OR_GAP, NO_DECISION: refuse, no local fallback
        rseq = val
        self._f("after_reserve")
        try:
            self.rec.append(
                {"type": "RESERVATION", "token_id": tid, "reservation_seq": rseq, "decision_seq": t["decision_seq"]}
            )
        except RecorderDown:
            if self.store.transition(tid, "RELEASED", "no ack") != "OK":
                pass  # stays RESERVED, becomes UNKNOWN on recovery
            return Outcome("REFUSED", "NO_RESERVATION_ACK")
        self._f("before_boundary")
        try:
            bseq = self.rec.append(
                {
                    "type": "BOUNDARY",
                    "token_id": tid,
                    "executor": view["class"],
                    "first_act": {
                        "FREAD": "return bytes",
                        "FWRITE": "create temp file",
                        "HTTP": "name resolution",
                        "MSG": "adapter submit",
                    }[view["class"]],
                }
            )
        except RecorderDown:
            self.store.transition(tid, "RELEASED", "no boundary ack")
            return Outcome("REFUSED", "NO_BOUNDARY_ACK")
        if self.store.transition(tid, "BOUNDARY") != "OK":
            return Outcome("REFUSED", "STATE")
        order = ExecOrder(
            os.urandom(16), tid, rseq, bseq, canonical, t["effect_digest"], t["resource_hint"], attachments or {}
        )
        self._f("after_order")
        try:
            res = self.executors[view["class"]].run(order)
        except BaseException:
            res = Result("UNKNOWN", "CRASH")
        # outcome
        final = {"COMMITTED": "COMMITTED", "NOT_EXECUTED": "NOT_EXECUTED"}.get(res.status, "UNKNOWN")
        try:
            self._f("before_outcome")
            self.rec.append({"type": "OUTCOME", "token_id": tid, "state": final, "code": res.code})
        except Exception:
            return Outcome("UNKNOWN", "OUTCOME_NOT_RECORDED", res, state="BOUNDARY")
        self.store.transition(tid, final, res.code)
        self._settle(t, final)
        return Outcome("EXECUTED" if final == "COMMITTED" else final, res.code, res, final)

    def reconcile(self, token_id: bytes, probe: Callable[[], Dict]) -> str:
        """UNK-2 and UNK-3: read-only probe, then a RECONCILE record. Never an automatic retry."""
        if self.store.state(token_id) != "UNKNOWN":
            return self.store.state(token_id) or "ABSENT"
        r = probe()
        verdict = r.get("verdict", "STAYS_UNKNOWN")
        self.rec.append({"type": "RECONCILE", "token_id": token_id, "verdict": verdict, "evidence": r.get("evidence")})
        if verdict == "COMMITTED":
            self.store.force_state(token_id, "COMMITTED", "reconciled")
        elif verdict == "NOT_EXECUTED_CONFIRMED":
            self.store.force_state(token_id, "NOT_EXECUTED", "reconciled")
        return self.store.state(token_id)
