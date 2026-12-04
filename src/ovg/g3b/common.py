"""G3b shared rules: refusal type, config, global input rules G-1 to G-5,
normalisations N1 to N6, and the canonical percent codec.

Engineering decision (docs/decisions.md): the percent codec canonicalises by
decoding every valid triplet to its octet and re-emitting per U-1, rather than
decoding only unreserved characters (N4). Rationale: N4 alone would let ':'
and '%3A' survive as two canonical forms for one delivery target, which
breaks injectivity (A14). U-2 refusals ('/' '\' NUL) are checked after
decoding, so the encoded and literal forms are treated identically.
"""
from __future__ import annotations

import time
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional

REFUSE_CODES = ("ENC", "NFC", "CTRL", "LEN", "FIELD", "TYPE", "DUP",
                "AMB", "UNREG", "SYN", "RESOURCE", "CLASS")


class Refuse(Exception):
    def __init__(self, code: str, detail: str = ""):
        assert code in REFUSE_CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass
class RootProfile:
    root_id: str
    case_insensitive: bool = False
    colon_is_separator: bool = False  # declared per platform profile (F-1)
    reserved_names: tuple = ()        # AMB-R2 list for this root
    no_follow_supported: bool = True  # O-6: platform primitive


@dataclass
class Config:
    """Deployment configuration G3b may consult. Data only, no authority."""
    channels: tuple = ("devsink",)            # closed channel list (1.3)
    hdr_allowlist: tuple = ()                 # P-HDR, set by contract
    roots: Dict[str, RootProfile] = field(default_factory=dict)
    workspace_root: str = "workspace"         # FWRITE root must be this
    len_subj: int = 998
    len_body: int = 1 << 20
    len_hbody: int = 1 << 20
    len_fread: int = 1 << 20
    len_fwrite: int = 1 << 20
    len_url: int = 8192                       # DEV-DEFAULT, not a spec parameter
    budget_seconds: float = 2.0               # P-G3B-T (DEV-DEFAULT)
    budget_bytes: int = 64 << 20              # P-G3B-M (DEV-DEFAULT)


class Budget:
    def __init__(self, cfg: Config):
        self.deadline = time.monotonic() + cfg.budget_seconds
        self.cfg = cfg

    def check(self):
        if time.monotonic() > self.deadline:
            raise Refuse("RESOURCE", "time budget exhausted")


BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
ZERO_WIDTH = set(range(0x200B, 0x200E)) | {0x2060, 0xFEFF}
TAG_CHARS = set(range(0xE0000, 0xE0080))


def check_destination_string(s: str, what: str = "field"):
    """G-1, G-2, G-5 for destination and path fields."""
    if not isinstance(s, str):
        raise Refuse("TYPE", f"{what} is not a string")
    if "\x00" in s:
        raise Refuse("CTRL", f"NUL in {what}")
    for ch in s:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o < 0xA0:
            raise Refuse("CTRL", f"control character in {what}")
        if o in BIDI or o in ZERO_WIDTH or o in TAG_CHARS:
            raise Refuse("CTRL", f"bidi, zero-width or tag character in {what}")
    if unicodedata.normalize("NFC", s) != s:
        raise Refuse("NFC", f"{what} is not NFC")


def check_body_bytes(b: bytes, limit: int, what: str = "body"):
    if not isinstance(b, (bytes, bytearray)):
        raise Refuse("TYPE", f"{what} is not bytes")
    if len(b) > limit:
        raise Refuse("LEN", f"{what} over limit")


def check_no_extra_fields(proposal: dict, allowed: set):
    extra = set(proposal) - allowed
    if extra:
        raise Refuse("FIELD", f"unknown fields {sorted(extra)}")


def n1_lower(s: str) -> str:
    return s.lower()  # N1: ASCII case-fold; callers restrict to ASCII first


def ascii_only(s: str, code: str = "SYN", what: str = "field") -> str:
    for ch in s:
        if ord(ch) > 0x7F:
            raise Refuse(code, f"non-ASCII in {what}")
    return s


# U-1 allowed unescaped octets. "/" allowed in path only.
_UNESCAPED_COMMON = set(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    b"-._~!$&'()*+,;=:@"
)


def canonical_percent(s: str, allow_slash: bool, what: str) -> str:
    """U-1 to U-5. Input must be ASCII (U-5). Returns the canonical form.

    Decodes every valid triplet to its octet; refuses decoded '/', '\\' and
    NUL (U-2); re-emits each octet literally if allowed, else %XX upper (N3).
    """
    ascii_only(s, "SYN", what)
    out: List[str] = []
    i = 0
    allowed = set(_UNESCAPED_COMMON)
    if allow_slash:
        allowed.add(ord("/"))
    while i < len(s):
        ch = s[i]
        if ch == "%":
            if i + 2 >= len(s) + 1 and i + 3 > len(s):
                raise Refuse("AMB", f"dangling % in {what}")
            if i + 2 > len(s) - 1:
                raise Refuse("AMB", f"dangling % in {what}")
            hx = s[i + 1 : i + 3]
            try:
                octet = int(hx, 16)
            except ValueError:
                raise Refuse("AMB", f"non-hex triplet in {what}")
            if len(hx) != 2:
                raise Refuse("AMB", f"bad triplet in {what}")
            if octet in (0x00, 0x2F, 0x5C):
                raise Refuse("AMB", f"encoded slash, backslash or NUL in {what}")
            i += 3
        else:
            octet = ord(ch)
            if ch == "\\":
                raise Refuse("AMB", f"backslash in {what}")
            if ch == "/":
                if not allow_slash:
                    raise Refuse("AMB", f"slash in {what}")
            i += 1
        if octet in allowed:
            out.append(chr(octet))
        else:
            out.append("%%%02X" % octet)
    return "".join(out)


def check_dot_segments(path: str, what: str = "path"):
    segs = path.split("/")
    for seg in segs[1:]:  # path always starts with "/"
        if seg == "":
            raise Refuse("AMB", f"empty segment in {what}")
        if seg in (".", ".."):
            raise Refuse("AMB", f"dot segment in {what}")


def parse_domain(domain: str, what: str = "domain") -> str:
    """A-3 domain rules. Returns the N1/N5-lowered canonical domain."""
    check_destination_string(domain, what)
    ascii_only(domain, "SYN", what)
    if domain.endswith("."):
        raise Refuse("AMB", f"trailing dot in {what}")
    if len(domain) > 253:
        raise Refuse("SYN", f"{what} too long")
    labels = domain.split(".")
    if len(labels) < 2:
        raise Refuse("SYN", f"{what} needs at least two labels")
    out = []
    for lab in labels:
        if not 1 <= len(lab) <= 63:
            raise Refuse("SYN", f"label length in {what}")
        if lab.startswith("-") or lab.endswith("-"):
            raise Refuse("SYN", f"label starts or ends with '-' in {what}")
        for ch in lab:
            if not (ch.isascii() and (ch.isalnum() or ch == "-")):
                raise Refuse("SYN", f"bad character in {what} label")
        out.append(lab.lower())
    return ".".join(out)


def is_ip_literal(domain: str) -> bool:
    labels = domain.split(".")
    return all(lab.isdigit() for lab in labels)


def parse_ipv4(host: str) -> str:
    """Dotted-decimal four-octet only, each 0-255, no leading zeros (AMB-H1)."""
    parts = host.split(".")
    if len(parts) != 4:
        raise Refuse("AMB", "numeric host not in dotted-decimal form")
    for p in parts:
        if not p.isdigit() or (len(p) > 1 and p.startswith("0")) or len(p) > 3:
            raise Refuse("AMB", "bad IPv4 octet")
        if int(p) > 255:
            raise Refuse("AMB", "IPv4 octet over 255")
    return host
