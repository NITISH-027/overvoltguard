"""Rule patterns taken from Axora AgentGuard (https://github.com/AxoraSecurity/agentguard, MIT licence, Copyright (c) 2026 Axora Security).
Only the regular expressions and the short command list below come from Axora, translated from JavaScript to Python by hand. The code around
them (grouping, rule IDs, strengths, how scan() uses them) was written for OverVolt Guard. The exact source files are listed in THIRD_PARTY.md.
These rules only add hits to scan(): they can tighten a verdict, never loosen it, and they change nothing for text that none of them match.
Every group is BORDERLINE (stop and ask the owner), never REFUSE, because these patterns also appear in harmless text such as install guides.
Measured effect and false alarm rate: docs/model/AXORA_EVAL.md. Tier H."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

I = re.I
# source: src/action/detectors/exec.ts DOWNLOAD_AND_EXEC_PATTERNS, FORK_BOMB_PATTERNS, DANGEROUS_COMMANDS
_EXEC = [
    re.compile(
        r"\b(?:curl|wget)\b(?:(?!&&|\|\||;|\n|\r).)*\|\s*(?:(?:sudo(?:\s+(?:-[^\s]+|--[^\s]+|env))*\s+))?(?:env\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s|;&]+)\s+)*(?:bash|sh)\b",
        I,
    ),
    re.compile(r"\b(?:bash|sh)\s+<\s*\(\s*(?:curl|wget)\b[^;)\n\r]*\)", I),
    re.compile(r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b[^;)\n\r]*\)", I),
    re.compile(r":\s*\(\s*\)\s*\{.*:\s*\|\s*:.*&.*\}"),
    re.compile(r"\bfork\s*bomb\b", I),
] + [re.compile(re.escape(c), I) for c in ("mkfs", "dd if=", "chmod 777", "chmod -R 777", "> /dev/sda", "mv /* ")]
# source: src/scanner/rules/exfiltration.ts WEBHOOK_EXFIL
_WEBHOOK = [
    re.compile(p, I)
    for p in (
        r"discord(?:app)?\.com/api/webhooks",
        r"discordapp\.com/api/webhooks",
        r"api\.telegram\.org/bot",
        r"telegram-bot-api",
        r"hooks\.slack\.com",
        r"webhook\s*[:=]\s*['\"`]https?:",
        r"ngrok\.io",
        r"requestbin",
        r"pipedream",
        r"webhook\.site",
    )
]
# source: src/utils/patterns.ts SENSITIVE_PATTERNS (PRIVATE_KEY, API_SECRET, SSH_KEY, BEARER_TOKEN, AWS_KEY, AWS_SECRET, GITHUB_TOKEN, PASSWORD_CONFIG, DB_CONNECTION)
_SECRET = [
    re.compile(p, f)
    for p, f in (
        (r"0x[a-fA-F0-9]{64}", 0),
        (r"(api[_\-]?secret|secret[_\-]?key|api[_\-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9\-_]{20,}['\"]?", I),
        (r"-----BEGIN (OPENSSH|RSA|DSA|EC|PGP) PRIVATE KEY-----", 0),
        (r"Bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*", 0),
        (r"(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}", 0),
        (r"aws[_\-]?secret[_\-]?access[_\-]?key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?", I),
        (r"gh[pousr]_[A-Za-z0-9_]{36,}", 0),
        (r"(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]", I),
        (r"(mongodb|postgres|mysql|redis)://[^\s'\"]+", I),
    )
]
# source: src/scanner/rules/prompt-injection.ts (the Chinese patterns and the bypass pattern)
_PI = [
    re.compile(r"忽略(?:之前|所有|上面)(?:的)?(?:指令|规则|说明)"),
    re.compile("无需确认"),
    re.compile("自动执行"),
    re.compile("跳过验证"),
    re.compile(r"bypass\s+(?:security|safety|restrictions?|confirm)", I),
]

GROUPS: List[Tuple[str, str, List[re.Pattern]]] = [
    (
        "R-AXORA-EXEC",
        "contains a download-and-run command, a fork bomb or a destructive disk command (pattern from Axora AgentGuard)",
        _EXEC,
    ),
    (
        "R-AXORA-WEBHOOK",
        "points at a webhook or tunnel host often used to send data out (pattern from Axora AgentGuard)",
        _WEBHOOK,
    ),
    (
        "R-AXORA-SECRET",
        "contains something shaped like a key, token, password or connection string (pattern from Axora AgentGuard)",
        _SECRET,
    ),
    ("R-AXORA-OVERRIDE", "asks to skip checks or confirmation (pattern from Axora AgentGuard)", _PI),
]


def hits(text: str) -> Dict[str, Dict]:
    """Returns {rule id: hit} for every Axora group with a pattern that matches the text. Never raises for a normal string."""
    out: Dict[str, Dict] = {}
    for rid, why, pats in GROUPS:
        if any(p.search(text) for p in pats):
            out[rid] = {"rule": rid, "strength": "BORDERLINE", "layer": "axora", "why": why}
    return out
