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

import html
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import List, Optional
from urllib.parse import parse_qs, urlparse

from ..g8.chain import KeyWindow
from ..panel.render import build_panel, render_html
from ..service import client_call

NAME_OK = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def make_server(state: str, bundle_root: str, port: int = 0, never_show: Optional[List[str]] = None) -> ThreadingHTTPServer:
    sock = os.path.join(state, "guard.sock")
    never = [x.encode() for x in (never_show or []) if x]

    def page(title: str, body: str) -> bytes:
        return ("<!doctype html><meta charset=utf-8><title>" + html.escape(title) + "</title><body style='font-family:sans-serif'>"
                "<p><a href='/'>home</a> | <a href='/task'>task</a> | <a href='/incidents'>incidents</a> | <a href='/manage'>management</a></p>"
                "<p><i>Explanation only. This page enforces nothing and can change no decision.</i></p>" + body).encode()

    def bundles():
        return sorted(d for d in os.listdir(bundle_root) if NAME_OK.match(d) and os.path.isdir(os.path.join(bundle_root, d)))

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, data: bytes, ctype="text/html; charset=utf-8"):
            for n in never:
                if n in data:
                    code, data = 500, b"refused: response contained a registered value"
                    break
            self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Cache-Control", "no-store"); self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/":
                return self.send(200, page("OverVolt Guard", "<h1>OverVolt Guard dashboard</h1><p>DEV build. Tier H. See each page for limits.</p>"))
            if u.path == "/task":
                return self.send(200, page("Task", "<h2>New task</h2><form method=post action=/task/preview>"
                                 "<p>One target per line as CLASS:target, for example MSG:user@example.com</p>"
                                 "<textarea name=targets rows=4 cols=50></textarea><p><button>Preview in plain words</button></p></form>"))
            if u.path == "/incidents":
                li = "".join(f"<li><a href='/incident?b={html.escape(b)}'>{html.escape(b)}</a></li>" for b in bundles())
                return self.send(200, page("Incidents", "<h2>Bundles</h2><ul>" + (li or "<li>none</li>") + "</ul>"))
            if u.path == "/incident":
                b = (parse_qs(u.query).get("b") or [""])[0]
                if not NAME_OK.match(b) or b not in bundles():
                    return self.send(404, page("Not found", "<p>no such bundle</p>"))
                d = os.path.join(bundle_root, b)
                try:
                    keys = {k: KeyWindow(bytes.fromhex(v["pub"]), v["not_before"], v["not_after"]) for k, v in json.load(open(os.path.join(d, "judge_keys.json"))).items()}
                    anchor = bytes.fromhex(open(os.path.join(d, "anchor_pub.hex")).read().strip())
                    return self.send(200, render_html(build_panel(d, keys, anchor)).encode())
                except Exception as e:
                    return self.send(200, page("Incident", "<h2>NOT RE-DERIVED</h2><p>The verifier could not run on this bundle (" + html.escape(type(e).__name__) + "). No result is shown.</p>"))
            if u.path == "/manage":
                try:
                    st = client_call(sock, "status", {})
                except OSError:
                    return self.send(200, page("Management", "<h2>Management</h2><p>service not reachable</p>"))
                pend = "".join(f"<li>{html.escape(c)}: {html.escape(v['kind'])} (PENDING, cannot apply: the admin path is not built)</li>" for c, v in st["pending"].items())
                return self.send(200, page("Management", f"<h2>Management</h2><p>Freeze state: <b>{'FROZEN' if st['frozen'] else 'not frozen'}</b></p>"
                                 f"<p>Ledger parameters: {html.escape(str(st['ledger_params']))}</p><h3>Pending changes</h3><ul>{pend or '<li>none</li>'}</ul>"
                                 "<p>Notices and delays: not built. Actions go to the admin path, which is not built. This page has no action buttons.</p>"))
            return self.send(404, page("Not found", "<p>not found</p>"))

        def do_POST(self):
            u = urlparse(self.path)
            n = min(int(self.headers.get("Content-Length") or 0), 8192)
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
                tv = "".join(f"{html.escape(t)}\n" for t in targets)
                return self.send(200, page("Preview", "<h2>Plain words</h2><pre>" + html.escape(r["plain_words"]) + "</pre>"
                                 "<form method=post action=/task/submit><input type=hidden name=targets value=\"" + html.escape("\n".join(targets), quote=True) + "\">"
                                 "<button>Submit to the guard</button></form><p>Nothing is signed until you submit.</p>"))
            return self.send(200, page("Submitted", "<h2>Submitted</h2><p>Contract hash: <code>" + html.escape(r["contract_hash"]) + "</code></p>"))

    return ThreadingHTTPServer(("127.0.0.1", port), H)
