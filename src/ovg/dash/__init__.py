"""Dashboard server (spec 17.3). Explanation, not enforcement. Standard library only, binds 127.0.0.1.
DB-1 task page: preview in plain words (service preview, no signing) and submit (a client call to the service).
DB-2 incident list and DB-3 evidence panel: the panel from ovg.panel for a bundle under the bundle root, re-derived by the verifier
on every request. If the verifier fails it shows NOT RE-DERIVED (DB-7).
DB-4 management page: freeze state and pending changes from the service status. No action buttons: actions go to the admin path.
DB-5 there is no route that changes a decision, a contract clause or a policy. Only POST /task/preview and POST /task/submit exist.
DB-6 a response is refused if it contains a registered plaintext handed to the server at start (a self-check, not a scan of the world).
Limits (D-31): no login, localhost only, no TLS. Judge keys come from files beside the bundle, so the verification is not independent.
Nobody has looked at it in a browser other than the author, and the appendix has no dashboard test."""

from __future__ import annotations

import gzip
import hashlib
import html
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import List, Optional
from urllib.parse import parse_qs, urlparse

from ..g8.chain import KeyWindow
from .ratelimit import RateLimiter, DEFAULT_LIMIT, DEFAULT_WINDOW_S
from ..panel.render import build_panel, render_html
from ..service import client_call
from .. import web
from ..web import pages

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
MAX_BODY = (
    8192  # bytes, the limit the dashboard already used; a larger POST body is rejected with 413 instead of being cut
)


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
    sock = os.path.join(state, "guard.sock")
    never = [x.encode() for x in (never_show or []) if x]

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

    def bundles():
        return sorted(
            d for d in os.listdir(bundle_root) if NAME_OK.match(d) and os.path.isdir(os.path.join(bundle_root, d))
        )

    import mimetypes

    limiter = RateLimiter(*rate)
    mimetypes.add_type("image/webp", ".webp")
    big = threading.Lock()
    srv_port: List[int] = []

    def safe(n: str) -> bool:
        return bool(NAME_OK.match(n or "")) and n in bundles()

    def svc_status():
        try:
            return client_call(sock, "status", {})
        except OSError:
            return None

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def host_ok(self) -> bool:
            h = (self.headers.get("Host") or "").lower()
            return h in ("127.0.0.1:%d" % srv_port[0], "localhost:%d" % srv_port[0]) or h in [
                x.lower() for x in (extra_hosts or [])
            ]

        head_only = False

        def body(self, data: bytes):
            if not self.head_only:
                self.wfile.write(data)

        def jsend(self, obj, code=200):
            return self.send(code, json.dumps(obj).encode(), "application/json")

        def security_headers(self):
            for k, v in SECURITY_HEADERS:
                self.send_header(k, v)
            if extra_hosts:  # hosted demo behind https: ask browsers to stay on https
                self.send_header("Strict-Transport-Security", "max-age=15552000")

        def gz(self, data: bytes, ctype: str):
            """gzip text answers when the client asks for it. Returns (bytes, extra headers)."""
            if (
                len(data) > 512
                and ctype.split(";")[0] in COMPRESSIBLE
                and "gzip" in (self.headers.get("Accept-Encoding") or "")
            ):
                return gzip.compress(data, 6, mtime=0), [("Content-Encoding", "gzip"), ("Vary", "Accept-Encoding")]
            return data, []

        def static(self, name: str):
            f = web.STATIC / name
            if "/" in name or not NAME_OK.match(name) or not f.is_file():
                return self.send(404, b"not found", "text/plain")
            data = f.read_bytes()
            ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
            etag = '"' + hashlib.sha256(data).hexdigest()[:20] + '"'
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.security_headers()
                self.end_headers()
                return
            data, extra = self.gz(data, ctype)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.security_headers()
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("ETag", etag)
            self.send_header(
                "Cache-Control", "public, max-age=86400" if ctype == "image/webp" else "no-cache"
            )  # css and js revalidate by ETag
            self.end_headers()
            self.body(data)

        def api_get(self, path: str):
            if path == "/api/state":
                st = svc_status()
                return self.jsend(
                    {"ok": False}
                    if st is None
                    else {k: st[k] for k in ("ok", "frozen", "pending", "chain_records", "ledger_params")}
                )
            if path == "/api/stats":
                return self.jsend(web.register_stats())
            if path == "/api/suite":
                r = web.suite_result()
                return self.jsend({"ok": bool(r), **(r or {})})
            if path == "/api/owner":
                try:
                    return self.jsend(json.load(open(web.ROOT / "docs" / "owner.json")))
                except (OSError, ValueError):
                    return self.jsend({})
            if path == "/api/activity":
                try:
                    return self.jsend(client_call(sock, "activity", {}))
                except OSError:
                    return self.jsend({"ok": False, "events": []})
            if path == "/api/bundles":
                return self.jsend({"bundles": web.bundle_list(bundle_root, bundles())})
            return self.send(404, b"not found", "text/plain")

        def body_length(self):
            """Content-Length as an int, or None when it is over MAX_BODY or not a number. The body is rejected, never cut short."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None
            return n if 0 <= n <= MAX_BODY else None

        def api_post(self, path: str):
            if self.headers.get("X-OVG") != "1":
                return self.jsend({"ok": False, "reason": "missing header"}, 403)
            n = self.body_length()
            if n is None:
                return self.jsend({"ok": False, "reason": "request body too large"}, 413)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self.jsend({"ok": False, "reason": "bad json"}, 400)
            op = path.rsplit("/", 1)[-1]
            name = str(body.get("bundle", ""))
            if op in ("arena", "arena_verify"):  # stateless sandbox (D-46): no service, no shared state, no Freeze
                from ..web import arena

                try:
                    if op == "arena":
                        return self.jsend(arena.run(str(body.get("text", "")), str(body.get("owner", ""))))
                    return self.jsend(arena.verify_chain(body.get("records")))
                except Exception as e:
                    return self.jsend({"ok": False, "reason": "error: " + type(e).__name__})
            with big:
                try:
                    if op == "attack":
                        r = web.demo_attack(bundle_root)
                        try:
                            d = client_call(sock, "dircheck", {"address": r["attacker"]})
                            r["address"] = "Recipient: " + (
                                "in directory (ACTIVE)"
                                if d.get("usable")
                                else "not in directory (%s)" % d.get("reason")
                            )
                        except OSError:
                            r["address"] = "Recipient: directory not reachable"
                        return self.jsend(r)
                    if op == "agent":
                        from ..web import agent_story

                        r = web.demo_attack(bundle_root)
                        sc = client_call(sock, "scan", {"text": agent_story.PAGE, "source": "demo-agent"})
                        return self.jsend(agent_story.build(r, sc))
                    if op == "normal":
                        r = client_call(sock, "submit-task", {"targets": ["MSG:user@example.com"]})
                        d = client_call(sock, "dircheck", {"address": "user@example.com"})
                        r["address"] = "Recipient: " + (
                            "in directory (ACTIVE)"
                            if d.get("usable")
                            else "not registered as a principal (%s)" % d.get("reason")
                        )
                        return self.jsend(r)
                    if op == "scan":
                        return self.jsend(
                            client_call(sock, "scan", {"text": str(body.get("text", ""))[:200000], "source": "demo"})
                        )
                    if op == "freeze":
                        return self.jsend(client_call(sock, "freeze", {}))
                    if op == "tamper":
                        return self.jsend(web.demo_tamper(bundle_root, name, safe))
                    if op == "verify":
                        return self.jsend(web.demo_verify(bundle_root, name, safe))
                except OSError:
                    return self.jsend({"ok": False, "reason": "service not reachable"})
                except Exception as e:
                    return self.jsend({"ok": False, "reason": "error: " + type(e).__name__})
            return self.jsend({"ok": False, "reason": "unknown operation"}, 404)

        def send(self, code, data: bytes, ctype="text/html; charset=utf-8"):
            for n in never:
                if n in data:
                    code, data = 500, b"refused: response contained a registered value"
                    break
            data, extra = self.gz(data, ctype)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in extra:
                self.send_header(k, v)
            self.security_headers()
            # reads revalidate (keeps back/forward cache usable); answers to POST are never stored
            self.send_header("Cache-Control", "no-cache" if self.command in ("GET", "HEAD") else "no-store")
            self.end_headers()
            self.body(data)

        def do_GET(self):
            u = urlparse(self.path)
            if not self.host_ok():
                return self.send(403, b"forbidden host", "text/plain")
            if u.path.startswith("/static/"):
                return self.static(u.path[8:])
            if u.path.startswith("/api/"):
                return self.api_get(u.path)
            if u.path == "/favicon.ico":
                return self.send(204, b"", "image/x-icon")
            if u.path == "/":
                return self.send(200, pages.landing().encode())
            if u.path == "/dashboard":
                return self.send(200, pages.dashboard().encode())
            if u.path == "/demo":
                return self.send(200, pages.demo().encode())
            if u.path == "/arena":
                return self.send(200, pages.arena().encode())
            if u.path == "/results":
                return self.send(200, pages.results().encode())
            if u.path == "/directory":
                st = svc_status()
                return self.send(200, pages.directory((st or {}).get("principals", {})).encode())
            if u.path == "/task":
                return self.send(
                    200,
                    page(
                        "Task",
                        "<h2>New task</h2><form method=post action=/task/preview>"
                        "<p>One target per line as CLASS:target, for example MSG:user@example.com</p>"
                        '<textarea name=targets rows=4 cols=50 aria-label="Targets, one per line"></textarea><p><button>Preview in plain words</button></p></form>',
                    ),
                )
            if u.path == "/incidents":
                return self.send(200, pages.listing_incidents().encode())
            if u.path in ("/incident", "/incident/panel"):
                b = (parse_qs(u.query).get("b") or [""])[0]
                if not NAME_OK.match(b) or b not in bundles():
                    return self.send(404, page("Not found", "<p>no such bundle</p>"))
                d = os.path.join(bundle_root, b)
                try:
                    keys = {
                        k: KeyWindow(bytes.fromhex(v["pub"]), v["not_before"], v["not_after"])
                        for k, v in json.load(open(os.path.join(d, "judge_keys.json"))).items()
                    }
                    anchor = bytes.fromhex(open(os.path.join(d, "anchor_pub.hex")).read().strip())
                    if u.path == "/incident/panel":
                        return self.send(200, render_html(build_panel(d, keys, anchor)).encode())
                    v = web._verify(d)
                    rows = (
                        "<table class=tbl><tr><th>Event</th><th>Label</th><th>Reason</th></tr>"
                        + "".join(
                            f"<tr><td>{html.escape(str(e['id']))}</td><td>{html.escape(str(e['label']))}</td><td>{html.escape(str(e['reason']))}</td></tr>"
                            for e in v["events"]
                        )
                        + "</table>"
                    )
                    return self.send(200, pages.incident(b, v["result"], v["rederived"], rows, True).encode())
                except Exception as e:
                    return self.send(
                        200,
                        pages.incident(
                            b,
                            "NOT RE-DERIVED",
                            False,
                            "<p>The verifier could not run on this bundle ("
                            + html.escape(type(e).__name__)
                            + "). No result is shown.</p>",
                            False,
                        ).encode(),
                    )
            if u.path == "/manage":
                st = svc_status()
                if st is None:
                    return self.send(
                        200,
                        page(
                            "Management",
                            "<h2>Management</h2><p>service not reachable</p><p>This page enforces nothing.</p>",
                        ),
                    )
                st = dict(st)
                st["unset"] = web.parameters()["unset"]
                return self.send(200, pages.manage(st).encode())
            return self.send(404, page("Not found", "<p>not found</p>"))

        def do_HEAD(self):
            """Same headers as GET, no body (monitors and link checkers use HEAD)."""
            self.head_only = True
            self.do_GET()

        def do_POST(self):
            u = urlparse(self.path)
            if not self.host_ok():
                return self.send(403, b"forbidden host", "text/plain")
            if not limiter.allow(
                self.client_address[0]
            ):  # write endpoints only: pages and static files are not limited
                return self.jsend({"ok": False, "reason": "too many requests, try again in a minute"}, 429)
            if u.path.startswith("/api/demo/"):
                return self.api_post(u.path)
            n = self.body_length()
            if n is None:
                return self.send(413, b"request body too large", "text/plain")
            form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
            targets = [t.strip() for t in (form.get("targets") or [""])[0].splitlines() if t.strip()]
            if u.path not in ("/task/preview", "/task/submit") or not targets or any(":" not in t for t in targets):
                return self.send(400, page("Bad request", "<p>bad request</p>"))
            try:
                r = client_call(sock, "submit-task", {"targets": targets, "preview": u.path == "/task/preview"})
            except OSError:
                return self.send(200, page("Task", "<p>service not reachable</p>"))
            if not r.get("ok"):
                return self.send(200, page("Task", "<p>Refused: " + html.escape(str(r.get("reason"))) + "</p>"))
            if r.get("preview"):
                "".join(f"{html.escape(t)}\n" for t in targets)
                return self.send(
                    200,
                    page(
                        "Preview",
                        "<h2>Plain words</h2><pre>" + html.escape(r["plain_words"]) + "</pre>"
                        '<form method=post action=/task/submit><input type=hidden name=targets value="'
                        + html.escape("\n".join(targets), quote=True)
                        + '">'
                        "<button>Submit to the guard</button></form><p>Nothing is signed until you submit.</p>",
                    ),
                )
            return self.send(
                200,
                page(
                    "Submitted",
                    "<h2>Submitted</h2><p>Contract hash: <code>" + html.escape(r["contract_hash"]) + "</code></p>",
                ),
            )

    srv = ThreadingHTTPServer((host, port), H)
    srv_port.append(srv.server_address[1])
    return srv
