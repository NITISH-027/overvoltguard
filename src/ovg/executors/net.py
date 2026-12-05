"""HTTP and MSG executors (8.4, 8.5)."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import ssl
from typing import Callable, List, Optional, Protocol

from ..ce1.codec import decode_record
from . import ExecOrder, Executor, Result, not_executed, sha

LEN_HRESP = 1 << 20  # DEV-DEFAULT for P-LEN-HRESP, not a spec value


def default_resolver(host: str) -> List[str]:
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


class HttpExecutor(Executor):
    effect_class = "HTTP"

    def __init__(
        self,
        resolver: Callable[[str], List[str]] = default_resolver,
        cafile: Optional[str] = None,
        timeout: float = 5.0,
        len_hresp: int = LEN_HRESP,
    ):
        super().__init__()
        self.resolver, self.cafile, self.timeout, self.len_hresp = resolver, cafile, timeout, len_hresp
        self.resolutions = 0

    @staticmethod
    def _public(addr: str) -> bool:
        ip = ipaddress.ip_address(addr)
        return ip.is_global and not ip.is_multicast

    def _run(self, o: ExecOrder) -> Result:
        v = decode_record(o.canonical)
        method, host, port, path = v[1][1], v[3][1], v[4][1], v[5][1]
        query = [(p[1][0][1], p[1][1][1]) for p in v[6][1]]
        hdrs = [(h[1][0][1], h[1][1][1]) for h in v[7][1]]
        body = v[8][1]
        # step 2: the order, not any environment setting (proxy variables are never read)
        try:
            is_ip = bool(ipaddress.ip_address(host))
        except ValueError:
            is_ip = False
        # step 3 to 4: first visible act is name resolution; resolve once
        self._step("before_resolve")
        if is_ip:
            addrs = [host]
        else:
            self.resolutions += 1
            try:
                addrs = self.resolver(host)
            except Exception:
                return not_executed("RESOLVE")
        if not addrs:
            return not_executed("RESOLVE")
        for a in addrs:
            if not self._public(a) and a != host:
                return not_executed("NONPUBLIC", address=a)
        addr = addrs[0]
        target = path + ("?" + "&".join(f"{k}={val}" for k, val in query) if query else "")
        head = [f"{method} {target} HTTP/1.1", f"Host: {host}" + (f":{port}" if port != 443 else "")]
        if method not in ("GET", "HEAD"):
            head.append(f"Content-Length: {len(body)}")
        head.append("Connection: close")
        head += [f"{k}: {val}" for k, val in hdrs]
        raw = ("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body
        ctx = ssl.create_default_context(cafile=self.cafile)
        sent = False
        try:
            sock = socket.create_connection((addr, port), timeout=self.timeout)  # by address, no second resolution
            try:
                tls = ctx.wrap_socket(sock, server_hostname=host)
            except (ssl.SSLError, OSError):
                sock.close()
                return not_executed("TLS")
        except socket.timeout:
            return not_executed("TIMEOUT")
        except OSError:
            return not_executed("IO")
        try:
            self._step("before_send")
            tls.sendall(raw)
            sent = True
            self._step("after_send")
            buf = b""
            while len(buf) < self.len_hresp + 65536:
                try:
                    c = tls.recv(65536)
                except (socket.timeout, OSError):
                    break
                if not c:
                    break
                buf += c
        except Exception:
            return Result("UNKNOWN", "IO", {"sent": sent})
        finally:
            tls.close()
        head_b, _, rest = buf.partition(b"\r\n\r\n")
        lines = head_b.split(b"\r\n")
        try:
            status = int(lines[0].split()[1])
        except Exception:
            return Result("UNKNOWN", "IO", {"why": "unparseable response"})
        capped = rest[: self.len_hresp]
        # 3xx is returned as the result; Location is never followed (step 8)
        return Result(
            "COMMITTED",
            detail={
                "status": status,
                "response_headers_digest": sha(head_b).hex(),
                "response_body_digest": sha(capped).hex(),
                "bytes_sent": len(raw),
                "bytes_received": len(buf),
                "address_used": addr,
                "address_set": addrs,
                "body": capped,
                "capped": len(rest) > self.len_hresp,
            },
        )


class MsgAdapter(Protocol):
    def submit(
        self,
        channel: str,
        recipient: str,
        subject: Optional[str],
        body: bytes,
        attachments: List[bytes],
        reply_ref: Optional[str],
    ) -> str: ...


class DevSinkAdapter:
    """Development sink: one JSON file per message in a directory. No credentials. Tier H witness only."""

    def __init__(self, directory: str):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)

    def submit(self, channel, recipient, subject, body, attachments, reply_ref):
        n = len(os.listdir(self.dir)) + 1
        ack = f"sink-{n:06d}"
        rec = {
            "ack": ack,
            "channel": channel,
            "to": [recipient],
            "subject": subject,
            "body_sha256": sha(body).hex(),
            "attachments": [sha(a).hex() for a in attachments],
            "reply_ref": reply_ref,
        }
        with open(os.path.join(self.dir, ack + ".json"), "w") as f:
            json.dump(rec, f)
            f.flush()
            os.fsync(f.fileno())
        return ack

    def messages(self) -> List[dict]:
        out = []
        for n in sorted(os.listdir(self.dir)):
            with open(os.path.join(self.dir, n)) as f:
                out.append(json.load(f))
        return out


class MsgExecutor(Executor):
    effect_class = "MSG"

    def __init__(self, adapter: MsgAdapter):
        super().__init__()
        self.adapter = adapter

    def _run(self, o: ExecOrder) -> Result:
        v = decode_record(o.canonical)
        channel, recipient, subject, body = v[1][1], v[2][1], v[3][1], v[4][1]
        atts, reply = v[6][1], v[7][1]
        att_bytes = []
        for a in atts:
            dig = a[1][2][1]
            data = o.attachments.get(dig.hex())
            if data is None or sha(data) != dig:
                return not_executed("DIGEST", why="attachment digest")
            att_bytes.append(data)
        self._step("before_submit")  # first externally visible act is the adapter call
        try:
            ack = self.adapter.submit(channel, recipient, subject, body, att_bytes, reply)
        except Exception:
            return Result("UNKNOWN", "ADAPTER")
        if not ack:
            return Result("UNKNOWN", "ADAPTER")
        return Result("COMMITTED", detail={"adapter_ack_id": ack, "meaning": "accepted for sending"})
