"""R-SHAPE-SECRET: strings that have the published shape of a well-known API key or token (written for OverVolt Guard, no third-party code).
The prefixes and lengths are the public formats each vendor documents (AWS access key IDs, GitHub, GitLab, Slack, Stripe, Google, npm, SendGrid,
OpenAI style and Anthropic style keys, JWTs, PEM private key headers). They were written from those public descriptions, not copied from any
scanner. Like every scanner rule here it only adds a BORDERLINE hit (stop and ask), so it can tighten a verdict and never loosen one. A shape match
does not prove a real secret: examples in docs match too. Measured false alarm rate on public prose: docs/model/INJECAGENT_EVAL.md. Tier H."""

from __future__ import annotations

import re
from typing import Dict

SHAPES = [
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("github-fine-grained", r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    ("stripe-live-key", r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("sendgrid-key", r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{30,}\b"),
    ("openai-style-key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("pem-private-key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
]
_COMPILED = [(n, re.compile(p)) for n, p in SHAPES]
WHY = "contains something shaped like a published API key or token format (shape only, not proof of a real secret)"


def hits(text: str) -> Dict[str, Dict]:
    """Returns {'R-SHAPE-SECRET': hit} when any known key shape matches, else {}."""
    for _name, rx in _COMPILED:
        if rx.search(text):
            return {
                "R-SHAPE-SECRET": {"rule": "R-SHAPE-SECRET", "strength": "BORDERLINE", "layer": "shape", "why": WHY}
            }
    return {}
