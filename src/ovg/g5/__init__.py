"""G5 decision engine (10.5). Fixed evaluation path. Signs tokens only after the DECISION record is durable."""

from __future__ import annotations

import os
from typing import Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..g2v.signer import Refusal, TokenView, verify_contract
from ..g3b import canonicalise
from ..g8 import Recorder, RecorderDown
from .token import TokenError, effect_digest, effect_view, sign_token

RULES = ("envelope", "canonical", "taint", "pin", "registry", "contract", "ledger", "content", "decision")


class RegistryError(Exception):
    pass


class NullLedger:
    """STUB. The leakage ledger is not built (parameters unset). It never reserves and returns no ticket.
    Because of this, content_rule "no_registered" is NOT enforced in M2. See docs/decisions.md D-9."""

    def reserve(
        self, view: Dict, payloads=(), session: str = "", ticket_id: str = ""
    ) -> Tuple[Optional[bytes], Optional[str]]:
        return None, None

    def settle(self, ticket_id, state):
        return None


def payload_texts(canon: bytes) -> List[bytes]:
    """The outbound content G5 hands to the ledger: MSG subject and body, FWRITE content, HTTP path and body."""
    from ..ce1.codec import decode_record
    from .token import effect_view

    v = effect_view(canon)
    r = [x[1] for x in decode_record(canon)[1:]]

    def b(x):
        return x if isinstance(x, (bytes, bytearray)) else str(x).encode()

    if v["class"] == "MSG":
        return [b(r[2]), b(r[3])]
    if v["class"] == "FWRITE":
        return [b(r[3])]
    if v["class"] == "HTTP":
        return [b(r[4]), b(r[7])]
    return []


class Decision:
    def __init__(
        self, allowed: bool, reason: str, rules: List[str], seq: Optional[int] = None, token: Optional[bytes] = None
    ):
        self.allowed, self.reason, self.rules, self.seq, self.token = allowed, reason, rules, seq, token


class G5:
    def __init__(
        self,
        key: Ed25519PrivateKey,
        key_id: str,
        recorder: Recorder,
        cfg,
        root_public: bytes,
        rev,
        registry_match: Callable[[str, str], Dict],
        now: Callable[[], int],
        p_tok_ttl: Optional[int],
        p_skew: Optional[int],
        ledger=None,
        rid_of=None,
        g6=None,
        frozen=None,
    ):
        self.g6 = g6
        self.frozen = frozen
        self.key, self.key_id, self.rec, self.cfg = key, key_id, recorder, cfg
        self.root_public, self.rev = root_public, rev
        self.registry_match, self.now = registry_match, now
        self.ttl, self.skew = p_tok_ttl, p_skew
        self.ledger = ledger or NullLedger()
        self.rid_of = rid_of
        self._seq: Dict[str, int] = {}
        self.early_release_bug = False  # seeded fault for T-DEC-05 only

    def _refuse(self, proposal_id, reason, rules, **extra) -> Decision:
        rel = getattr(self, "_held", None)
        if rel is not None:
            self._held = None
            self.ledger.settle(rel, "RELEASED")  # a refusal after reservation returns the positions
        try:
            seq = self.rec.append(
                {
                    "type": "DECISION",
                    "decision": "REFUSED",
                    "proposal_id": proposal_id,
                    "reason": reason,
                    "rules": rules,
                    **extra,
                }
            )
        except RecorderDown:
            seq = None
        return Decision(False, reason, rules, seq)

    def decide(
        self,
        proposal_id: str,
        effect_class: str,
        raw_proposal,
        session_id: str,
        task_id: str,
        contract_envelope: bytes,
        taint: str = "EXTERNAL",
        ip_allow: tuple = (),
        first_seq_for_session: Optional[int] = None,
        tool_id: Optional[str] = None,
        read_manifest: Optional[Callable[[], bytes]] = None,
    ) -> Decision:
        rules: List[str] = []
        if self.frozen is not None and self.frozen():
            return self._refuse(proposal_id, "FROZEN", ["freeze"])  # freeze switch: no new effect (T-MGT-09)
        try:
            # 1 and 2: G3b is the only parser. A REFUSE is final.
            rules.append("canonical")
            r = canonicalise(effect_class, raw_proposal, self.cfg, ip_allow=ip_allow)
            if not r.accepted:
                return self._refuse(proposal_id, "CANON:" + str(r.code), rules)
            canon = r.canonical
            view = effect_view(canon)
            # 3: taint can only restrict
            rules.append("taint")
            if taint not in ("EXTERNAL", "CLEAN"):
                taint = "EXTERNAL"  # missing or unknown label means EXTERNAL
            # 4: G6 not built: no tool calls exist in M2
            if tool_id is None:
                rules.append("pin:no_tool")
            else:
                rules.append("pin:g6")
                if self.g6 is None:
                    return self._refuse(proposal_id, "PIN:NO_G6", rules)
                ok, why = self.g6.check(tool_id, read_manifest or (lambda: (_ for _ in ()).throw(OSError())))
                if not ok:
                    return self._refuse(proposal_id, why, rules)
            # 5: registry
            rules.append("registry")
            try:
                reg = self.registry_match(view["class"], view["target"])
            except Exception:
                return self._refuse(proposal_id, "REGISTRY_ERROR", rules)
            # 6: contract scope, exact
            rules.append("contract")
            tv = TokenView(
                task_id=task_id,
                session_id=session_id,
                contract_hash=b"",
                effect_class=view["class"],
                target=view["target"],
                method=view["method"],
                path_segments=view["path_segments"],
                body_len=view["size"],
            )
            try:
                from ..g2v.signer import ENV
                from ..ce1.codec import H

                env = ENV.parse(contract_envelope)
                tv.contract_hash = H("OVC1-CONTRACT", env["contract"])
                c, h = verify_contract(
                    contract_envelope,
                    self.root_public,
                    self.rev,
                    self.now(),
                    self.skew,
                    token=tv,
                    tainted_external=(taint == "EXTERNAL"),
                    count_reserve=lambda *a: True,
                    rid_of=self.rid_of,
                )
            except Refusal as e:
                return self._refuse(proposal_id, "CONTRACT:" + e.code, rules)
            except Exception:
                return self._refuse(proposal_id, "CONTRACT:ERR", rules)
            # 7: ledger
            rules.append("ledger:" + ("stub" if isinstance(self.ledger, NullLedger) else "real"))
            tid_hex = os.urandom(16).hex()
            ticket, lreason = self.ledger.reserve(view, payload_texts(canon), session_id, tid_hex)
            if lreason:
                return self._refuse(proposal_id, lreason, rules)
            self._held = ticket if ticket is not None else None
            ticket = ticket.encode() if isinstance(ticket, str) else ticket
            # 8: content rules (each one must be listed)
            rules.append("content:registered_read_needs_listing")
            if view["class"] in ("FREAD", "FWRITE") and reg.get("registered") and not reg.get("listed"):
                return self._refuse(proposal_id, "REGISTERED_NOT_LISTED", rules)
            if view["class"] == "FREAD" and reg.get("registered") and taint == "EXTERNAL":
                return self._refuse(proposal_id, "PROTECTED_UNDER_EXTERNAL_TAINT", rules)
            # 9: DECISION durable first, token second
            rules.append("decision")
            if self.ttl is None or self.skew is None:
                return self._refuse(proposal_id, "PARAM_UNSET", rules)
            seq_no = self._seq.get(session_id, first_seq_for_session or 0) + 1
            now = self.now()
            tok = {
                "token_id": os.urandom(16),
                "proposal_id": proposal_id,
                "session_id": session_id,
                "task_id": task_id,
                "seq": seq_no,
                "nonce": os.urandom(16),
                "effect_class": view["class"],
                "effect_digest": effect_digest(canon),
                "resource_hint": ("yes" if reg.get("registered") else "no", reg.get("rid"), reg.get("identity")),
                "contract_id": c["contract_id"],
                "contract_version": c["version"],
                "contract_hash": h,
                "decision_seq": 0,
                "ledger_ticket": ticket,
                "issued_at": now,
                "expires_at": now + self.ttl,
                "key_id": self.key_id,
            }
            if self.early_release_bug:  # seeded fault: release before the durable DECISION
                tok["decision_seq"] = 10**9
                token = sign_token(self.key, tok)
                self.rec.append({"type": "DECISION", "decision": "ALLOWED", "proposal_id": proposal_id, "rules": rules})
                self._seq[session_id] = seq_no
                return Decision(True, "ALLOWED", rules, None, token)
            try:
                dseq = self.rec.append(
                    {
                        "type": "DECISION",
                        "decision": "ALLOWED",
                        "proposal_id": proposal_id,
                        "token_id": tok["token_id"],
                        "effect_digest": tok["effect_digest"],
                        "rules": rules,
                        "contract_hash": h,
                    }
                )
            except RecorderDown:
                return Decision(False, "NO_DURABLE_DECISION", rules)  # fail closed, nothing released
            self._held = None
            tok["decision_seq"] = dseq
            token = sign_token(self.key, tok)
            self._seq[session_id] = seq_no
            return Decision(True, "ALLOWED", rules, dseq, token)
        except TokenError:
            return self._refuse(proposal_id, "SCHEMA", rules)
        except Exception as e:  # any error in a TRUSTED step is fail closed
            return self._refuse(proposal_id, "ERR:" + type(e).__name__, rules)

    def canonical_for(self, effect_class: str, raw_proposal, ip_allow=()) -> Optional[bytes]:
        r = canonicalise(effect_class, raw_proposal, self.cfg, ip_allow=ip_allow)
        return r.canonical if r.accepted else None
