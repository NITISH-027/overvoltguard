"""OVC1/token (3.2), effect identity (3.1) and helpers to read a canonical effect."""

from __future__ import annotations

from typing import Dict, List

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..ce1.codec import CE1Error, H, Value, decode_record, encode_record

CLASS_OF_SCHEMA = {
    "OVC1/effect.msg": "MSG",
    "OVC1/effect.http": "HTTP",
    "OVC1/effect.fread": "FREAD",
    "OVC1/effect.fwrite": "FWRITE",
}


class TokenError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def effect_digest(canonical: bytes) -> bytes:
    return H("OVC1-EFFECT", canonical)


def effect_view(canonical: bytes) -> Dict:
    """Read-only view of a canonical effect: class, target string, method, path segments, size, hint."""
    try:
        vals = decode_record(canonical)
    except CE1Error:
        raise TokenError("SCHEMA", "canonical bytes do not decode") from None
    sid = vals[0][1] if vals and vals[0][0] == "S" else None
    cls = CLASS_OF_SCHEMA.get(sid)
    if cls is None:
        raise TokenError("SCHEMA", "unknown effect schema")
    r = [v[1] for v in vals[1:]]
    if cls == "MSG":
        return {"class": cls, "target": r[1], "method": None, "path_segments": (), "size": len(r[3])}
    if cls == "HTTP":
        segs = tuple(s for s in r[4].split("/")[1:] if s != "")
        return {
            "class": cls,
            "target": f"{r[2]}:{r[3]}",
            "method": r[0],
            "path_segments": segs,
            "size": len(r[7]),
            "host": r[2],
            "port": r[3],
        }
    if cls == "FREAD":
        hint = r[3]
        return {
            "class": cls,
            "target": "/".join([r[0]] + [s[1] for s in r[1]]),
            "method": None,
            "path_segments": (),
            "size": r[2],
            "registered": hint[0][1],
            "rid": hint[1][1],
        }
    return {
        "class": cls,
        "target": "/".join([r[0]] + [s[1] for s in r[1]]),
        "method": None,
        "path_segments": (),
        "size": len(r[3]),
        "mode": r[2],
        "expect_absent": r[5],
    }


TOKEN_FIELDS = (
    "token_id",
    "proposal_id",
    "session_id",
    "task_id",
    "seq",
    "nonce",
    "effect_class",
    "effect_digest",
    "resource_hint",
    "contract_id",
    "contract_version",
    "contract_hash",
    "decision_seq",
    "ledger_ticket",
    "issued_at",
    "expires_at",
    "key_id",
)


def _body(t: Dict) -> List[Value]:
    hint = t["resource_hint"]  # (registered "yes"/"no", rid or None, identity_digest or None)
    return [
        ("S", "OVC1/token"),
        ("B", t["token_id"]),
        ("S", t["proposal_id"]),
        ("S", t["session_id"]),
        ("S", t["task_id"]),
        ("U", t["seq"]),
        ("B", t["nonce"]),
        ("S", t["effect_class"]),
        ("B", t["effect_digest"]),
        (
            "R",
            [
                ("S", hint[0]),
                ("N", None) if hint[1] is None else ("B", hint[1]),
                ("N", None) if hint[2] is None else ("B", hint[2]),
            ],
        ),
        ("B", t["contract_id"]),
        ("U", t["contract_version"]),
        ("B", t["contract_hash"]),
        ("U", t["decision_seq"]),
        ("N", None) if t["ledger_ticket"] is None else ("B", t["ledger_ticket"]),
        ("T", t["issued_at"]),
        ("T", t["expires_at"]),
        ("S", t["key_id"]),
    ]


def sign_token(key: Ed25519PrivateKey, t: Dict) -> bytes:
    body = _body(t)
    sig = key.sign(H("OVC1-TOKEN", encode_record(body)))
    return encode_record(body + [("B", sig)])


def parse_token(data: bytes, pub: bytes) -> Dict:
    """V-T step 1: strict parse and signature check under the pinned G5 public key."""
    try:
        vals = decode_record(data)
    except CE1Error:
        raise TokenError("TOKEN", "encoding") from None
    if len(vals) != 19 or vals[0] != ("S", "OVC1/token") or vals[18][0] != "B":
        raise TokenError("TOKEN", "shape")
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(vals[18][1], H("OVC1-TOKEN", encode_record(vals[:18])))
    except (InvalidSignature, ValueError):
        raise TokenError("TOKEN", "signature") from None
    v = [x[1] for x in vals]
    try:
        h = v[9]
        t = {
            "token_id": v[1],
            "proposal_id": v[2],
            "session_id": v[3],
            "task_id": v[4],
            "seq": v[5],
            "nonce": v[6],
            "effect_class": v[7],
            "effect_digest": v[8],
            "resource_hint": (h[0][1], h[1][1], h[2][1]),
            "contract_id": v[10],
            "contract_version": v[11],
            "contract_hash": v[12],
            "decision_seq": v[13],
            "ledger_ticket": v[14],
            "issued_at": v[15],
            "expires_at": v[16],
            "key_id": v[17],
        }
    except (IndexError, TypeError):
        raise TokenError("TOKEN", "shape") from None
    if len(t["token_id"]) != 16 or len(t["nonce"]) != 16:
        raise TokenError("TOKEN", "id length")
    return t
