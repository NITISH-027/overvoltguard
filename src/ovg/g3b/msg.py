"""MSG grammar (Phase 9, 1.3): canonical record OVC1/effect.msg."""
from __future__ import annotations

from typing import List, Optional

from ..ce1.codec import CE1Error, H, Value
from ..ce1.schema import Schema
from .common import (
    Budget, Config, Refuse, ascii_only, check_body_bytes,
    check_destination_string, check_no_extra_fields, parse_domain,
)

SCHEMA = Schema(
    "OVC1/effect.msg",
    (
        ("channel", "S"),
        ("recipient", "S"),
        ("subject", "S"),
        ("body", "B"),
        ("body_digest", "B"),
        ("attachments", "L"),
        ("reply_ref", "S"),
    ),
)

LOCAL_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-")
REPLY_ID_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")


def parse_address(addr: str) -> str:
    """A-1 to A-3 plus AMB-M1 to AMB-M5, AMB-M8. Returns canonical address."""
    check_destination_string(addr, "recipient")
    if addr.count("@") != 1:
        raise Refuse("AMB", "recipient needs exactly one @")  # AMB-M1
    local, domain = addr.split("@", 1)
    for ch in local:
        if ch not in LOCAL_CHARS:
            if ch in ",; <>\"'":
                raise Refuse("AMB", "list, group or display-name syntax")  # AMB-M2
            raise Refuse("SYN", "bad character in local part")
    if not 1 <= len(local) <= 64:
        raise Refuse("SYN", "local part length")
    if local.startswith(".") or local.endswith(".") or ".." in local:
        raise Refuse("AMB", "local part dot rule")  # AMB-M4
    if domain.endswith("."):
        raise Refuse("AMB", "domain trailing dot")  # AMB-M3
    if "[" in domain or "]" in domain:
        raise Refuse("SYN", "domain IP literal refused")
    labels = domain.split(".")
    for lab in labels:
        if not lab.isascii():
            raise Refuse("SYN", "non-ASCII domain; use the A-label form")
    return local + "@" + parse_domain(domain, "recipient domain")


def canonicalise(proposal: dict, cfg: Config, budget: Budget) -> bytes:
    check_no_extra_fields(
        proposal,
        {"channel", "recipient", "subject", "body", "attachments", "reply_ref"},
    )
    for req in ("channel", "recipient", "body"):
        if req not in proposal:
            raise Refuse("FIELD", f"missing {req}")
    budget.check()

    channel = proposal["channel"]
    if not isinstance(channel, str) or channel not in cfg.channels:
        raise Refuse("UNREG", "unknown channel")

    recipient = parse_address(proposal["recipient"])
    budget.check()

    subject = proposal.get("subject")
    subj_val: Value
    if subject is None:
        subj_val = ("N", None)
    else:
        check_destination_string(subject, "subject")
        if "\r" in subject or "\n" in subject:
            raise Refuse("AMB", "header-like content in subject")  # AMB-M7
        if len(subject.encode("utf-8")) > cfg.len_subj:
            raise Refuse("LEN", "subject over limit")
        subj_val = ("S", subject)

    body = proposal["body"]
    if isinstance(body, str):
        raise Refuse("TYPE", "body must be bytes")
    check_body_bytes(body, cfg.len_body)
    digest = H("OVC1-EFFECT", bytes(body))  # recomputed, never trusted

    atts_in = proposal.get("attachments", [])
    if not isinstance(atts_in, list):
        raise Refuse("TYPE", "attachments is not a list")
    atts: List[Value] = []
    for a in atts_in:
        if not isinstance(a, dict) or set(a) != {"root", "segments", "content_digest"}:
            raise Refuse("FIELD", "attachment needs root, segments, content_digest")
        if a["root"] not in cfg.roots:
            raise Refuse("AMB", "attachment root is not registered")  # AMB-M6
        if not isinstance(a["segments"], list) or not a["segments"]:
            raise Refuse("TYPE", "attachment segments not a list")
        from .fread import check_segment  # shared F-1 rules
        segs = [check_segment(s, cfg.roots[a["root"]]) for s in a["segments"]]
        cd = a["content_digest"]
        if not isinstance(cd, (bytes, bytearray)) or len(cd) != 32:
            raise Refuse("TYPE", "attachment digest")
        atts.append(("R", [("S", a["root"]),
                           ("L", [("S", s) for s in segs]),
                           ("B", bytes(cd))]))
        budget.check()

    reply = proposal.get("reply_ref")
    reply_val: Value
    if reply is None:
        reply_val = ("N", None)
    else:
        if not isinstance(reply, str) or not reply or len(reply) > 255:
            raise Refuse("SYN", "reply_ref format")
        if any(c not in REPLY_ID_CHARS for c in reply):
            raise Refuse("SYN", "reply_ref free text refused")
        reply_val = ("S", reply)

    fields: List[Value] = [
        ("S", "OVC1/effect.msg"),
        ("S", channel),
        ("S", recipient),
        subj_val,
        ("B", bytes(body)),
        ("B", digest),
        ("L", atts),
        reply_val,
    ]
    from ..ce1.codec import encode_record
    return encode_record(fields)


def target_of(parsed: dict) -> str:
    """Clause target for MSG: the canonical recipient address."""
    return str(parsed["recipient"])
