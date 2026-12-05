"""The request handler of the dashboard: routing, security headers, static files and the task form."""

from __future__ import annotations

import gzip
import hashlib
import html
import json
import mimetypes
import os
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

from .. import web
from ..g8.chain import KeyWindow
from ..panel.render import build_panel, render_html
from ..service import client_call
from ..web import pages
from .context import COMPRESSIBLE, MAX_BODY, NAME_OK, SECURITY_HEADERS, Context, page
from .demo_ops import run_arena_op, run_demo_op

TASK_FORM = (
    "<h2>New task</h2><form method=post action=/task/preview>"
    "<p>One target per line as CLASS:target, for example MSG:user@example.com</p>"
    '<textarea name=targets rows=4 cols=50 aria-label="Targets, one per line"></textarea>'
    "<p><button>Preview in plain words</button></p></form>"
)
SIMPLE_PAGES = {
    "/": pages.landing,
    "/dashboard": pages.dashboard,
    "/demo": pages.demo,
    "/arena": pages.arena,
    "/results": pages.results,
    "/incidents": pages.listing_incidents,
}


class Handler(BaseHTTPRequestHandler):
    ctx: Context  # set on the subclass that make_server builds
    head_only = False

    def log_message(self, *a):
        pass

    # ---- request checks and low-level answers
    def host_ok(self) -> bool:
        h = (self.headers.get("Host") or "").lower()
        port = self.ctx.srv_port[0]
        return h in ("127.0.0.1:%d" % port, "localhost:%d" % port) or h in [
            x.lower() for x in (self.ctx.extra_hosts or [])
        ]

    def body(self, data: bytes):
        if not self.head_only:
            self.wfile.write(data)

    def jsend(self, obj, code=200):
        return self.send(code, json.dumps(obj).encode(), "application/json")

    def security_headers(self):
        for k, v in SECURITY_HEADERS:
            self.send_header(k, v)
        if self.ctx.extra_hosts:  # hosted demo behind https: ask browsers to stay on https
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

    def send(self, code, data: bytes, ctype="text/html; charset=utf-8"):
        for n in self.ctx.never:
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

    def body_length(self):
        """Content-Length as an int, or None when it is over MAX_BODY or not a number. The body is rejected, never cut short."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        return n if 0 <= n <= MAX_BODY else None

    # ---- static files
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

    # ---- GET: api
    def api_get(self, path: str):
        ctx = self.ctx
        if path == "/api/state":
            st = ctx.svc_status()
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
                return self.jsend(client_call(ctx.sock, "activity", {}))
            except OSError:
                return self.jsend({"ok": False, "events": []})
        if path == "/api/bundles":
            return self.jsend({"bundles": web.bundle_list(ctx.bundle_root, ctx.bundles())})
        return self.send(404, b"not found", "text/plain")

    # ---- GET: pages
    def incident_page(self, u):
        ctx = self.ctx
        b = (parse_qs(u.query).get("b") or [""])[0]
        if not NAME_OK.match(b) or b not in ctx.bundles():
            return self.send(404, page("Not found", "<p>no such bundle</p>"))
        d = os.path.join(ctx.bundle_root, b)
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
                    f"<tr><td>{html.escape(str(e['id']))}</td><td>{html.escape(str(e['label']))}</td>"
                    f"<td>{html.escape(str(e['reason']))}</td></tr>"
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

    def manage_page(self):
        st = self.ctx.svc_status()
        if st is None:
            return self.send(
                200,
                page("Management", "<h2>Management</h2><p>service not reachable</p><p>This page enforces nothing.</p>"),
            )
        st = dict(st)
        st["unset"] = web.parameters()["unset"]
        return self.send(200, pages.manage(st).encode())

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
        if u.path in SIMPLE_PAGES:
            return self.send(200, SIMPLE_PAGES[u.path]().encode())
        if u.path == "/directory":
            st = self.ctx.svc_status()
            return self.send(200, pages.directory((st or {}).get("principals", {})).encode())
        if u.path == "/task":
            return self.send(200, page("Task", TASK_FORM))
        if u.path in ("/incident", "/incident/panel"):
            return self.incident_page(u)
        if u.path == "/manage":
            return self.manage_page()
        return self.send(404, page("Not found", "<p>not found</p>"))

    def do_HEAD(self):
        """Same headers as GET, no body (monitors and link checkers use HEAD)."""
        self.head_only = True
        self.do_GET()

    # ---- POST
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
        if op in ("arena", "arena_verify"):
            return self.jsend(run_arena_op(op, body))
        r = run_demo_op(self.ctx, op, body)
        if r is None:
            return self.jsend({"ok": False, "reason": "unknown operation"}, 404)
        return self.jsend(r)

    def task_post(self, u):
        n = self.body_length()
        if n is None:
            return self.send(413, b"request body too large", "text/plain")
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        targets = [t.strip() for t in (form.get("targets") or [""])[0].splitlines() if t.strip()]
        if u.path not in ("/task/preview", "/task/submit") or not targets or any(":" not in t for t in targets):
            return self.send(400, page("Bad request", "<p>bad request</p>"))
        try:
            r = client_call(self.ctx.sock, "submit-task", {"targets": targets, "preview": u.path == "/task/preview"})
        except OSError:
            return self.send(200, page("Task", "<p>service not reachable</p>"))
        if not r.get("ok"):
            return self.send(200, page("Task", "<p>Refused: " + html.escape(str(r.get("reason"))) + "</p>"))
        if r.get("preview"):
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

    def do_POST(self):
        u = urlparse(self.path)
        if not self.host_ok():
            return self.send(403, b"forbidden host", "text/plain")
        if not self.ctx.limiter.allow(
            self.client_address[0]
        ):  # write endpoints only: pages and static files are not limited
            return self.jsend({"ok": False, "reason": "too many requests, try again in a minute"}, 429)
        if u.path.startswith("/api/demo/"):
            return self.api_post(u.path)
        return self.task_post(u)
