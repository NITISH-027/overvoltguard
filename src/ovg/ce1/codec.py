"""CE-1 canonical encoding (Phase 9, section 0.2).

A record is an ordered sequence of fields in schema order. Each field is
encoded as: 1 byte type tag, 4 bytes big-endian length, then the value bytes.

Type tags: S string, B bytes, U unsigned integer (8 bytes BE),
T timestamp (integer microseconds since the epoch, UTC, 8 bytes BE),
L list (count then elements), N null, R nested record.

All hash and signature inputs are CE-1 bytes prefixed by an ASCII domain tag
followed by a zero byte (CE-1-5).
"""
from __future__ import annotations

import hashlib
import hmac
import unicodedata
from dataclasses import dataclass
from typing import List, Optional, Tuple, Union

TAGS = (b"S", b"B", b"U", b"T", b"L", b"N", b"R")

DOMAIN_TAGS = (
    "OVC1-EFFECT",
    "OVC1-CONTRACT",
    "OVC1-TOKEN",
    "OVC1-REC",
    "OVC1-TICK",
    "OVC1-BUNDLE",
    "OVC1-REGKEY",
    "OVC1-KEYCERT",  # SPEC GAP: cert signing has no tag in 0.2 CE-1-5; see docs/decisions.md D-2
)


class CE1Error(Exception):
    """Decoding or encoding refusal. `code` is a stable reason string."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# A field value: ("S", str) ("B", bytes) ("U", int) ("T", int)
# ("L", list of values) ("N", None) ("R", list of values)
Value = Tuple[str, object]


def _check_string(s: str) -> bytes:
    if not isinstance(s, str):
        raise CE1Error("TYPE", "string field is not a str")
    if "\x00" in s:
        raise CE1Error("CTRL", "NUL in string")
    try:
        b = s.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise CE1Error("ENC", "unpaired surrogate")
    if unicodedata.normalize("NFC", s) != s:
        raise CE1Error("NFC", "string is not NFC")
    return b


def encode_field(value: Value) -> bytes:
    tag, val = value
    if tag == "S":
        body = _check_string(val)  # type: ignore[arg-type]
    elif tag == "B":
        if not isinstance(val, (bytes, bytearray)):
            raise CE1Error("TYPE", "bytes field is not bytes")
        body = bytes(val)
    elif tag in ("U", "T"):
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            raise CE1Error("TYPE", f"{tag} field is not a non-negative int")
        if val >= 1 << 64:
            raise CE1Error("RANGE", f"{tag} field exceeds 64 bits")
        body = val.to_bytes(8, "big")
    elif tag == "L":
        if not isinstance(val, list):
            raise CE1Error("TYPE", "list field is not a list")
        if len(val) >= 1 << 32:
            raise CE1Error("LEN", "list too long")
        body = len(val).to_bytes(4, "big") + b"".join(encode_field(v) for v in val)
    elif tag == "N":
        if val is not None:
            raise CE1Error("TYPE", "null field carries a value")
        body = b""
    elif tag == "R":
        if not isinstance(val, list):
            raise CE1Error("TYPE", "record field is not a field list")
        body = encode_record(val)  # type: ignore[arg-type]
    else:
        raise CE1Error("TYPE", f"unknown tag {tag!r}")
    if len(body) >= 1 << 32:
        raise CE1Error("LEN", "field too long")
    return tag.encode("ascii") + len(body).to_bytes(4, "big") + body


def encode_record(fields: List[Value]) -> bytes:
    return b"".join(encode_field(f) for f in fields)


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise CE1Error("ENC", "truncated")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out


def decode_field(r: _Reader) -> Value:
    tag = r.take(1)
    if tag not in TAGS:
        raise CE1Error("ENC", f"unknown type tag {tag!r}")
    ln = int.from_bytes(r.take(4), "big")
    body = r.take(ln)
    t = tag.decode("ascii")
    if t == "S":
        try:
            s = body.decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise CE1Error("ENC", "string is not UTF-8")
        _check_string(s)
        return ("S", s)
    if t == "B":
        return ("B", body)
    if t in ("U", "T"):
        if ln != 8:
            raise CE1Error("ENC", f"{t} field length is not 8")
        return (t, int.from_bytes(body, "big"))
    if t == "N":
        if ln != 0:
            raise CE1Error("ENC", "null field with nonzero length")
        return ("N", None)
    if t == "L":
        sub = _Reader(body)
        if len(body) < 4:
            raise CE1Error("ENC", "list shorter than count")
        count = int.from_bytes(sub.take(4), "big")
        items = [decode_field(sub) for _ in range(count)]
        if sub.pos != len(body):
            raise CE1Error("ENC", "trailing bytes in list")
        return ("L", items)
    # R
    sub = _Reader(body)
    items = []
    while sub.pos < len(body):
        items.append(decode_field(sub))
    return ("R", items)


def decode_record(data: bytes) -> List[Value]:
    r = _Reader(data)
    out = []
    while r.pos < len(data):
        out.append(decode_field(r))
    return out


def tagged(domain_tag: str, payload: bytes) -> bytes:
    """CE-1-5: domain tag, a zero byte, then the CE-1 bytes."""
    if domain_tag not in DOMAIN_TAGS:
        raise CE1Error("TYPE", f"unknown domain tag {domain_tag!r}")
    return domain_tag.encode("ascii") + b"\x00" + payload


def H(domain_tag: str, payload: bytes) -> bytes:
    """Domain-tagged SHA-256. 0.1: collision-resistant, at least 256 bits."""
    return hashlib.sha256(tagged(domain_tag, payload)).digest()


def KD(key: bytes, domain_tag: str, payload: bytes) -> bytes:
    """Keyed digest (registry and ledger storage)."""
    return hmac.new(key, tagged(domain_tag, payload), hashlib.sha256).digest()
