"""Builds the dashboard HTTP server."""

from __future__ import annotations

import mimetypes
from http.server import ThreadingHTTPServer
from typing import List, Optional

from .context import Context
from .handler import Handler
from .ratelimit import DEFAULT_LIMIT, DEFAULT_WINDOW_S, RateLimiter


def make_server(
    state: str,
    bundle_root: str,
    port: int = 0,
    never_show: Optional[List[str]] = None,
    host: str = "127.0.0.1",
    extra_hosts: Optional[List[str]] = None,
    rate: tuple = (DEFAULT_LIMIT, DEFAULT_WINDOW_S),
) -> ThreadingHTTPServer:
    """host and extra_hosts are opt-in for a hosted demo (render_start.py). The default stays localhost only."""
    mimetypes.add_type("image/webp", ".webp")
    ctx = Context(
        state=state,
        bundle_root=bundle_root,
        limiter=RateLimiter(*rate),
        never=[x.encode() for x in (never_show or []) if x],
        extra_hosts=extra_hosts,
    )
    srv = ThreadingHTTPServer((host, port), type("H", (Handler,), {"ctx": ctx}))
    ctx.srv_port.append(srv.server_address[1])
    return srv
