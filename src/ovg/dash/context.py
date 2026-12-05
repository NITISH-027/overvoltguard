"""What every request handler of the dashboard shares: limits, headers, the service socket and the bundle list."""

from __future__ import annotations

import html
import os
import re
import threading
from dataclasses import dataclass, field
from typing import List, Optional

from ..service import client_call
from .ratelimit import RateLimiter

SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ),
)
COMPRESSIBLE = {"text/html", "text/css", "application/javascript", "text/javascript", "application/json"}
NAME_OK = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# bytes, the limit the dashboard already used; a larger POST body is rejected with 413 instead of being cut
MAX_BODY = 8192


@dataclass
class Context:
    """One per server. The handler class reads it through the class attribute `ctx`."""

    state: str
    bundle_root: str
    limiter: RateLimiter
    never: List[bytes] = field(default_factory=list)
    extra_hosts: Optional[List[str]] = None
    big: threading.Lock = field(default_factory=threading.Lock)
    srv_port: List[int] = field(default_factory=list)

    @property
    def sock(self) -> str:
        return os.path.join(self.state, "guard.sock")

    def bundles(self) -> List[str]:
        return sorted(
            d
            for d in os.listdir(self.bundle_root)
            if NAME_OK.match(d) and os.path.isdir(os.path.join(self.bundle_root, d))
        )

    def safe(self, n: str) -> bool:
        return bool(NAME_OK.match(n or "")) and n in self.bundles()

    def svc_status(self):
        try:
            return client_call(self.sock, "status", {})
        except OSError:
            return None


def page(title: str, body: str) -> bytes:
    return (
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>"
        + html.escape(title)
        + "</title><link rel=stylesheet href=/static/app.css><body style='padding:24px 32px;max-width:900px'>"
        "<nav aria-label='Main'><a href='/'>home</a> | <a href='/task'>task</a> | <a href='/incidents'>incidents</a> | <a href='/manage'>management</a></nav>"
        "<main id=main><h1>"
        + html.escape(title)
        + "</h1><p><i>Explanation only. This page enforces nothing and can change no decision.</i></p>"
        + body
        + "</main>"
    ).encode()
