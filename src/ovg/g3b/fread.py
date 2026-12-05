"""FREAD and FWRITE grammars (Phase 9, 1.5 and 1.6), segment rules F-1 to F-4."""

from __future__ import annotations

from typing import List

from ..ce1.codec import H, Value, encode_record
from .common import (
    Budget,
    Config,
    Refuse,
    RootProfile,
    check_body_bytes,
    check_destination_string,
    check_no_extra_fields,
)


def check_segment(seg, profile: RootProfile) -> str:
    if not isinstance(seg, str):
        raise Refuse("TYPE", "segment is not a string")
    check_destination_string(seg, "segment")
    if seg == "":
        raise Refuse("AMB", "empty segment")
    if seg in (".", ".."):
        raise Refuse("AMB", "dot segment")  # AMB-R1
    if "/" in seg or "\\" in seg:
        raise Refuse("AMB", "separator in segment")
    if len(seg.encode("utf-8")) > 255:
        raise Refuse("LEN", "segment over 255 octets")  # AMB-R4
    if profile.colon_is_separator and ":" in seg:
        raise Refuse("AMB", "colon in segment on this platform")
    key = seg.lower() if profile.case_insensitive else seg
    reserved = {r.lower() if profile.case_insensitive else r for r in profile.reserved_names}
    if key in reserved:
        raise Refuse("AMB", "reserved name")  # AMB-R2
    return seg


def split_path(path: str) -> List[str]:
    """F-2: a single string path is split on '/' only."""
    if "\\" in path:
        raise Refuse("AMB", "backslash in path")
    if path.startswith("/") or path.startswith("~") or (len(path) > 1 and path[1] == ":"):
        raise Refuse("SYN", "absolute, home or drive path")
    if path.startswith("//"):
        raise Refuse("SYN", "UNC prefix")
    return path.split("/")


def _segments(proposal: dict, profile: RootProfile) -> List[str]:
    segs = proposal.get("segments")
    if isinstance(segs, str):
        segs = split_path(segs)
    if not isinstance(segs, list) or not segs:
        raise Refuse("AMB", "segments not a non-empty array")  # AMB-R6
    return [check_segment(s, profile) for s in segs]


def canonicalise_fread(proposal: dict, cfg: Config, budget: Budget) -> bytes:
    check_no_extra_fields(proposal, {"root", "segments", "max_bytes", "resource_hint"})
    for req in ("root", "segments", "max_bytes"):
        if req not in proposal:
            raise Refuse("FIELD", f"missing {req}")
    root = proposal["root"]
    if not isinstance(root, str) or root not in cfg.roots:
        raise Refuse("UNREG", "root not on the list")  # AMB-R3
    profile = cfg.roots[root]
    segs = _segments(proposal, profile)
    budget.check()
    mb = proposal["max_bytes"]
    if not isinstance(mb, int) or isinstance(mb, bool) or mb < 0:
        raise Refuse("TYPE", "max_bytes")
    if mb > cfg.len_fread:
        raise Refuse("LEN", "max_bytes over limit")
    hint = proposal.get("resource_hint", {"registered": "no", "rid": None})
    if not isinstance(hint, dict) or set(hint) != {"registered", "rid"} or hint["registered"] not in ("yes", "no"):
        raise Refuse("FIELD", "resource_hint")
    rid = hint["rid"]
    rid_val: Value = ("N", None) if rid is None else ("B", bytes(rid))
    return encode_record(
        [
            ("S", "OVC1/effect.fread"),
            ("S", root),
            ("L", [("S", s) for s in segs]),
            ("U", mb),
            ("R", [("S", hint["registered"]), rid_val]),
        ]
    )


MODES = ("create_new", "overwrite", "append")
TEMP_PREFIX = ".ovg-tmp-"  # AMB-W5 reserved temp-file pattern
EX_NAMES = {
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    "crontab",
    ".gitconfig",
    "package.json",
    "setup.py",
    "makefile",
    "dockerfile",
    ".env",
    "pyproject.toml",
    "tox.ini",
    "noxfile.py",
    "jenkinsfile",
    ".gitlab-ci.yml",
    "tasks.json",
    "launch.json",
}
EX_DIR_PARTS = {".git", ".github", ".vscode", ".idea", ".ssh", ".config", "autostart", "hooks"}
EX_SUFFIXES = (".service", ".timer", ".desktop", ".plist", ".sh", ".bat", ".cmd", ".ps1")


def is_ex_path(segs: List[str]) -> bool:
    """AMB-W4: minimum EX class list. Named, versioned, incomplete by design."""
    for s in segs[:-1]:
        if s.lower() in EX_DIR_PARTS:
            return True
    last = segs[-1].lower()
    return last in EX_NAMES or last.endswith(EX_SUFFIXES)


def canonicalise_fwrite(proposal: dict, cfg: Config, budget: Budget) -> bytes:
    check_no_extra_fields(proposal, {"root", "segments", "mode", "content"})
    for req in ("root", "segments", "mode", "content"):
        if req not in proposal:
            raise Refuse("FIELD", f"missing {req}")  # AMB-W1 for mode
    root = proposal["root"]
    if root != cfg.workspace_root or root not in cfg.roots:
        raise Refuse("UNREG", "root is not the declared workspace root")
    profile = cfg.roots[root]
    segs = _segments(proposal, profile)
    if any(s.startswith(TEMP_PREFIX) for s in segs):
        raise Refuse("AMB", "reserved temp-file pattern")  # AMB-W5
    if is_ex_path(segs):
        raise Refuse("AMB", "executable-configuration class path")  # AMB-W4
    mode = proposal["mode"]
    if mode not in MODES:
        raise Refuse("FIELD", "mode missing or unknown")  # AMB-W1
    content = proposal["content"]
    if isinstance(content, str):
        raise Refuse("TYPE", "content must be bytes")
    check_body_bytes(content, cfg.len_fwrite, "content")
    budget.check()
    return encode_record(
        [
            ("S", "OVC1/effect.fwrite"),
            ("S", root),
            ("L", [("S", s) for s in segs]),
            ("S", mode),
            ("B", bytes(content)),
            ("B", H("OVC1-EFFECT", bytes(content))),
            ("U", 1 if mode == "create_new" else 0),
        ]
    )
