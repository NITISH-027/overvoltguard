"""G2v signing (2.6, 2.7) and V-C verification (2.8). Ed25519 via cryptography.

Keys created here are DEV keys: key ids start with "DEV-". No real credentials.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..ce1.codec import CE1Error, H, decode_record, encode_record, tagged
from ..ce1.schema import Schema
from ..g3b import Config, canonicalise
from . import contract as C

ENV = Schema(
    "OVC1/contract.signed",
    (("contract", "B"), ("contract_hash", "B"), ("signature", "B"), ("key_id", "S"), ("key_cert", "B")),
)
CERT = Schema(
    "OVC1/keycert",
    (("key_id", "S"), ("pubkey", "B"), ("task_id", "S"), ("not_before", "T"), ("not_after", "T"), ("root_sig", "B")),
)


class Refusal(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def _raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def new_dev_root() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


class KeyStore:
    """Per-task key store held by G2v. The root key only signs certs. DEV only."""

    def __init__(self, root: Ed25519PrivateKey):
        self._root = root
        self._task: Dict[str, Ed25519PrivateKey] = {}

    @property
    def root_public(self) -> bytes:
        return _raw(self._root.public_key())

    def issue_task_key(self, task_id: str, not_before: int, not_after: int) -> Tuple[str, bytes]:
        key = Ed25519PrivateKey.generate()
        key_id = "DEV-" + os.urandom(6).hex()
        self._task[key_id] = key
        body = encode_record(
            [
                ("S", "OVC1/keycert.body"),
                ("S", key_id),
                ("B", _raw(key.public_key())),
                ("S", task_id),
                ("T", not_before),
                ("T", not_after),
            ]
        )
        sig = self._root.sign(tagged("OVC1-KEYCERT", body))
        cert = CERT.build(
            key_id=key_id,
            pubkey=_raw(key.public_key()),
            task_id=task_id,
            not_before=not_before,
            not_after=not_after,
            root_sig=sig,
        )
        return key_id, cert

    def sign(self, key_id: str, data: bytes) -> bytes:
        return self._task[key_id].sign(data)


class RevocationRegister:
    """Interface (2.9 REV-1). Must be linearizable with the consume store in later milestones."""

    def is_revoked(self, ident: bytes | str) -> bool:
        raise NotImplementedError

    def revoke(self, ident: bytes | str, at: int, reason: str, admin_record: str) -> None:
        raise NotImplementedError

    def reachable(self) -> bool:
        raise NotImplementedError

    def newest_version(self, contract_id: bytes) -> int:
        raise NotImplementedError

    def note_version(self, contract_id: bytes, version: int) -> None:
        raise NotImplementedError


class MemoryRevocations(RevocationRegister):
    """In-memory only, for M1 tests. NOT durable. The durable register lives in the consume store (M2)."""

    def __init__(self):
        self._rev: Dict[object, tuple] = {}
        self._ver: Dict[bytes, int] = {}
        self.up = True

    def is_revoked(self, ident):
        return ident in self._rev

    def revoke(self, ident, at, reason, admin_record):
        self._rev[ident] = (at, reason, admin_record)

    def reachable(self):
        return self.up

    def newest_version(self, cid):
        return self._ver.get(cid, 0)

    def note_version(self, cid, v):
        self._ver[cid] = max(self._ver.get(cid, 0), v)


@dataclass
class SignedContract:
    envelope: bytes
    contract_hash: bytes
    contract: Dict


@dataclass
class Submission:
    """Structured submission as handed to G2v by H1. Every field is data, none is authority."""

    channel_ok: bool  # S-1: arrived via H1's channel with a valid host session
    contract_bytes: bytes  # built from the structured form
    rendered_text: str  # the plain words the user saw
    device_sig_ok: Optional[bool] = None  # S-7 where supported; None = unsupported
    permitted_classes: Tuple[str, ...] = C.CLASSES
    task_end: int = 0


class G2v:
    def __init__(
        self,
        keys: KeyStore,
        cfg: Config,
        revocations: RevocationRegister,
        turn_store: Callable[[str], Optional[str]],
        registry_ok: Callable[[str, str], bool],
        lookalike_flagged: Callable[[str, str], bool],
        chain_ack: Callable[[dict], bool],
        p_ctr_max: Optional[int],
        now: Callable[[], int],
    ):
        if p_ctr_max is None:
            raise Refusal("PARAM", "P-CTR-MAX not set; G2v will not sign")
        self.keys, self.cfg, self.rev = keys, cfg, revocations
        self.turn_store, self.registry_ok, self.lookalike_flagged = turn_store, registry_ok, lookalike_flagged
        self.chain_ack, self.p_ctr_max, self.now = chain_ack, p_ctr_max, now
        self._signed: Dict[bytes, SignedContract] = {}
        self._certs: Dict[str, bytes] = {}

    def sign(self, sub: Submission) -> SignedContract:
        if not sub.channel_ok:
            raise Refusal("S1", "not through H1 channel with valid session")
        try:
            c = C.parse_contract(sub.contract_bytes)
        except C.ContractError as e:
            raise Refusal("CONTRACT", e.detail) from None
        # S-8 consistency: duplicate or contradictory clauses
        seen = set()
        for cl in c["clauses"]:
            for t in cl["targets"]:
                k = (cl["effect_class"], t, tuple(cl["methods"]))
                if k in seen:
                    raise Refusal("S8", "duplicate clause target")
                seen.add(k)
        for d in c["deny"]:
            for cl in c["clauses"]:
                if d["effect_class"] == cl["effect_class"] and d["target"] in cl["targets"]:
                    raise Refusal("S8", "clause target is also denied")
        # S-2 canonical clause values, CL-1, CL-2
        for _i, cl in enumerate(c["clauses"]):
            if cl["effect_class"] not in sub.permitted_classes:
                raise Refusal("S6", "effect class not permitted")
            for t in cl["targets"]:
                if "*" in t or t == "any":
                    raise Refusal("CL2", "wildcard target")
                if not self._target_canonical(cl["effect_class"], t):
                    raise Refusal("S2", "target not canonical")
        # S-3 grounding
        self._check_grounding(c)
        # S-4 rendering digest equals deterministic rendering, and the text the user saw
        want = H("OVC1-CONTRACT", C.render_text(c).encode("utf-8"))
        if (
            c["confirmation"]["rendered_text_digest"] != want
            or H("OVC1-CONTRACT", sub.rendered_text.encode("utf-8")) != want
        ):
            raise Refusal("S4R", "rendered text digest mismatch")
        # registry or directory (appendix T-CTR-05) and lookalike flag (spec S-5)
        for cl in c["clauses"]:
            for t in cl["targets"]:
                if cl["recipient_kind"] == "principal" and not self.registry_ok(cl["effect_class"], t):
                    raise Refusal("S4", "principal target not in registry or directory")
                if self.lookalike_flagged(cl["effect_class"], t) and "[lookalike]" not in sub.rendered_text:
                    raise Refusal("S5", "lookalike without a flag in the rendering")
        # S-6 expiry
        self.now()
        if (
            c["expires_at"] <= c["issued_at"]
            or c["expires_at"] > sub.task_end
            or c["expires_at"] - c["issued_at"] > self.p_ctr_max
        ):
            raise Refusal("S6X", "expiry beyond task end or P-CTR-MAX")
        # S-7 (spec) version chain
        prev = self.rev.newest_version(c["contract_id"])
        if c["version"] != prev + 1:
            raise Refusal("S7", "version is not previous + 1")
        # device-bound signature where supported (appendix S-7)
        if sub.device_sig_ok is False:
            raise Refusal("S7D", "device-bound signature failed")
        # key and envelope
        # S-8 (spec): chain record with durable ack BEFORE release
        rec = {
            "type": "CONTRACT_CHANGE",
            "op": "sign" if c["version"] == 1 else "amend",
            "contract_id": c["contract_id"],
            "version": c["version"],
        }
        if not self.chain_ack(rec):
            raise Refusal("S8A", "no durable acknowledgement from the chain")
        h = H("OVC1-CONTRACT", sub.contract_bytes)
        sig = self.keys.sign(c["issuer_key_id"], h)
        cert = self._cert_for(c["issuer_key_id"])
        env = ENV.build(
            contract=sub.contract_bytes, contract_hash=h, signature=sig, key_id=c["issuer_key_id"], key_cert=cert
        )
        if c["supersedes"] is not None:
            # AM-1: supersede revocation and the new version in one step (in-memory here)
            self.rev.note_version(c["contract_id"], c["version"])
        else:
            self.rev.note_version(c["contract_id"], 1)
        sc = SignedContract(env, h, c)
        self._signed[c["contract_id"]] = sc
        return sc

    def amend_hash(self, cid: bytes) -> Optional[bytes]:
        s = self._signed.get(cid)
        return s.contract_hash if s else None

    def revoke(self, contract_id: bytes, reason: str, admin_record: str = "") -> None:
        rec = {"type": "CONTRACT_CHANGE", "op": "revoke", "contract_id": contract_id}
        if not self.chain_ack(rec):
            raise Refusal("S8A", "no durable acknowledgement from the chain")
        self.rev.revoke(contract_id, self.now(), reason, admin_record)

    # helpers
    def open_task(self, task_id: str, not_before: int, not_after: int) -> str:
        key_id, cert = self.keys.issue_task_key(task_id, not_before, not_after)
        self._certs[key_id] = cert
        return key_id

    def _cert_for(self, key_id: str) -> bytes:
        if key_id not in self._certs:
            raise Refusal("S2", "unknown issuer key")
        return self._certs[key_id]

    def _target_canonical(self, cls: str, t: str) -> bool:
        """CL-1: the target must be the printed canonical form of its class."""
        if cls == "MSG":
            r = canonicalise("MSG", {"channel": self.cfg.channels[0], "recipient": t, "body": b""}, self.cfg)
            return r.accepted and self._msg_recipient(r.canonical) == t
        if cls == "HTTP":
            host, _, port = t.rpartition(":")
            if not host or not port.isdigit():
                return False
            url = "https://" + host + (":" + port if port != "443" else "") + "/"
            r = canonicalise("HTTP", {"method": "GET", "url": url}, self.cfg, ip_allow=(host,))
            return (
                r.accepted
                and decode_record(r.canonical)[3][1] == host
                and str(decode_record(r.canonical)[4][1]) == port
            )
        parts = t.split("/")
        if len(parts) < 2:
            return False
        proposal = {"root": parts[0], "segments": parts[1:]}
        if cls == "FREAD":
            proposal["max_bytes"] = 1
            r = canonicalise("FREAD", proposal, self.cfg)
        else:
            proposal.update(mode="create_new", content=b"")
            r = canonicalise("FWRITE", proposal, self.cfg)
        return (
            r.accepted
            and "/".join([decode_record(r.canonical)[1][1]] + [s[1] for s in decode_record(r.canonical)[2][1]]) == t
        )

    @staticmethod
    def _msg_recipient(canon: bytes) -> str:
        return decode_record(canon)[2][1]

    def _check_grounding(self, c: Dict) -> None:
        need = {f"clauses[{i}].targets[{j}]" for i, cl in enumerate(c["clauses"]) for j in range(len(cl["targets"]))}
        have = {g["value_path"] for g in c["grounding"]}
        if need - have:
            raise Refusal("S3", "ungrounded value (GR-3)")
        for g in c["grounding"]:
            if g["source"] != "typed":
                continue
            turn = self.turn_store(g["turn_id"])
            if turn is None:
                raise Refusal("S3U", "typed-turn store cannot confirm the span (I-12)")
            span = turn[g["span_start"] : g["span_end"]]
            if H("OVC1-CONTRACT", span.encode("utf-8")) != g["turn_digest"]:
                raise Refusal("S3", "span digest mismatch (GR-1)")
            import re

            m = re.fullmatch(r"clauses\[(\d+)\]\.targets\[(\d+)\]", g["value_path"])
            if not m or span != c["clauses"][int(m[1])]["targets"][int(m[2])]:
                raise Refusal("S3", "span is not the value verbatim (GR-1)")


@dataclass
class TokenView:
    """The parts of a token V-C needs (steps 7, 9, 11)."""

    task_id: str
    session_id: str
    contract_hash: bytes
    effect_class: str
    target: str
    method: Optional[str] = None
    path_segments: Tuple[str, ...] = ()
    body_len: int = 0


def verify_contract(
    envelope: bytes,
    root_public: bytes,
    rev: RevocationRegister,
    now: int,
    p_skew: Optional[int],
    token: Optional[TokenView] = None,
    tainted_external: bool = False,
    count_reserve: Optional[Callable[[bytes, int, int], bool]] = None,
    rid_of: Optional[Callable[[str, str], Optional[bytes]]] = None,
) -> Tuple[Dict, bytes]:
    """V-C steps 1 to 11. Returns (contract, hash) or raises Refusal. Fails closed on every doubt."""
    if p_skew is None:
        raise Refusal("PARAM", "P-SKEW not set")
    # 1
    try:
        e = ENV.parse(envelope)
        c = C.parse_contract(e["contract"])
    except (CE1Error, C.ContractError) as ex:
        raise Refusal("CONTRACT", "envelope or contract: " + getattr(ex, "code", "?")) from None
    # 2
    h = H("OVC1-CONTRACT", e["contract"])
    if h != e["contract_hash"]:
        raise Refusal("CONTRACT", "hash mismatch")
    # 3
    try:
        cert = CERT.parse(e["key_cert"])
        body = encode_record(
            [
                ("S", "OVC1/keycert.body"),
                ("S", cert["key_id"]),
                ("B", cert["pubkey"]),
                ("S", cert["task_id"]),
                ("T", cert["not_before"]),
                ("T", cert["not_after"]),
            ]
        )
        Ed25519PublicKey.from_public_bytes(root_public).verify(cert["root_sig"], tagged("OVC1-KEYCERT", body))
    except (CE1Error, InvalidSignature, ValueError):
        raise Refusal("CONTRACT", "key_cert invalid") from None
    if (
        cert["key_id"] != e["key_id"]
        or cert["key_id"] != c["issuer_key_id"]
        or cert["task_id"] != c["task_id"]
        or not (cert["not_before"] <= c["issued_at"] and c["expires_at"] <= cert["not_after"])
    ):
        raise Refusal("CONTRACT", "key_cert does not cover this contract")
    # 4
    try:
        Ed25519PublicKey.from_public_bytes(cert["pubkey"]).verify(e["signature"], h)
    except (InvalidSignature, ValueError):
        raise Refusal("CONTRACT", "signature invalid") from None
    # 5
    if not rev.reachable():
        raise Refusal("REVOKE_UNREACHABLE", "revocation register unreachable (fail closed)")
    if rev.is_revoked(c["contract_id"]) or rev.is_revoked(e["key_id"]):
        raise Refusal("REVOKED", "contract or key revoked")
    # 6
    if now > c["expires_at"] + p_skew or now < c["issued_at"] - p_skew:
        raise Refusal("EXPIRED", "outside validity with P-SKEW")
    if token is not None:
        # 7
        if token.task_id != c["task_id"] or token.session_id != c["session_id"]:
            raise Refusal("CONTRACT", "task or session mismatch")
    # 8
    if rev.newest_version(c["contract_id"]) != c["version"]:
        raise Refusal("SUPERSEDED", "not the newest version")
    if token is None:
        return c, h
    # 11 is cheap and precedes the stateful count reservation
    if token.contract_hash != h:
        raise Refusal("CONTRACT", "token contract_hash mismatch")
    # 10 deny and protected refs (deny is evaluated first, before admitting by clause)
    for d in c["deny"]:
        if d["effect_class"] == token.effect_class and d["target"] == token.target:
            raise Refusal("DENY", "explicit denial")
    # 9
    admitted = None
    for i, cl in enumerate(c["clauses"]):
        if cl["effect_class"] != token.effect_class or token.target not in cl["targets"]:
            continue
        if token.effect_class == "HTTP":
            if token.method not in cl["methods"]:
                continue
            if cl["path_prefixes"] and not any(token.path_segments[: len(p)] == tuple(p) for p in cl["path_prefixes"]):
                continue
        if token.body_len > cl["max_body"]:
            continue
        admitted = i
        break
    if admitted is None:
        raise Refusal("NOCLAUSE", "no clause admits this effect")
    if token.effect_class == "FREAD" and tainted_external:
        for r in c["protected_refs"]:
            if rid_of is not None and rid_of(token.effect_class, token.target) == r["rid"]:
                raise Refusal("PROTECTED", "protected object read under external taint")
    if count_reserve is None or not count_reserve(c["contract_id"], admitted, c["clauses"][admitted]["max_count"]):
        raise Refusal("COUNT", "per-clause count not reserved")
    return c, h
