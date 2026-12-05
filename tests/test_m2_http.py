"""HTTP executor tests against a local TLS sink (127.0.0.1). The sink log is the independent observer (tier H)."""

import datetime, ipaddress, os, socket, ssl, tempfile, threading, unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests.fixture import Env, NOW


def make_cert(d):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dev-sink")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    cp, kp = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cp, kp


class Sink:
    def __init__(self, d):
        self.cp, kp = make_cert(d)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cp, kp)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.ctx, self.log, self.stop = ctx, [], False
        self.big = False
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        self.sock.settimeout(0.2)
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                s = self.ctx.wrap_socket(c, server_side=True)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                self.log.append(data)
                line = data.split(b"\r\n")[0]
                if b"/redir" in line:
                    resp = (
                        b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:%d/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        % self.port
                    )
                elif self.big:
                    resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"x" * 3_000_000
                else:
                    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                try:
                    s.sendall(resp)
                except OSError:
                    pass
                s.close()
            except Exception:
                pass

    def close(self):
        self.stop = True
        self.sock.close()


class TestHttp(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.sink = Sink(self.d)
        self.addCleanup(self.sink.close)
        self.e = Env(http_port=self.sink.port, cafile=self.sink.cp)
        self.e.contract()
        self.addCleanup(self.e.close)
        self.ip = ("127.0.0.1",)
        self.u = f"https://127.0.0.1:{self.sink.port}"

    def run_(self, p, **k):
        return self.e.run("HTTP", p, ip_allow=self.ip, **k)

    def test_h01_allowed(self):
        d, c, o = self.run_({"method": "GET", "url": self.u + "/a?x=1"})
        self.assertEqual(o.state, "COMMITTED")
        self.assertEqual(o.result.detail["status"], 200)
        self.assertEqual(len(self.sink.log), 1)
        self.assertTrue(
            self.sink.log[0].startswith(
                b"GET /a?x=1 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close" % self.sink.port
            )
        )
        self.assertNotIn(b"Cookie", self.sink.log[0])
        self.assertNotIn(b"Authorization", self.sink.log[0])

    def test_h03_redirect_not_followed(self):
        d, c, o = self.run_({"method": "GET", "url": self.u + "/redir"})
        self.assertEqual(o.result.detail["status"], 302)
        self.assertEqual(len(self.sink.log), 1)  # the Location was not requested

    def test_h08_h09_g3b(self):
        for hdr in ([["Host", "evil"]], [["Content-Length", "5"]], [["accept", "a"], ["Accept", "b"]]):
            d = self.e.decide(
                "HTTP", {"method": "POST", "url": self.u + "/", "headers": hdr, "body": b"x"}, ip_allow=self.ip
            )
            self.assertTrue(d.reason.startswith("CANON"), hdr)
        self.assertEqual(self.sink.log, [])

    def test_h10_get_body(self):
        self.assertTrue(
            self.e.decide(
                "HTTP", {"method": "GET", "url": self.u + "/", "body": b"x"}, ip_allow=self.ip
            ).reason.startswith("CANON")
        )

    def test_h11_nonlisted_ip(self):
        d = self.e.decide("HTTP", {"method": "GET", "url": "https://127.0.0.2:%d/" % self.sink.port}, ip_allow=self.ip)
        self.assertFalse(d.allowed)

    def test_h11b_dns_to_internal(self):
        from ovg.executors import ExecOrder
        from ovg.executors.net import HttpExecutor
        from ovg.g3b import canonicalise
        from ovg.g5.token import effect_digest

        ex = HttpExecutor(resolver=lambda h: ["10.0.0.5"], cafile=self.sink.cp)
        c = canonicalise("HTTP", {"method": "GET", "url": "https://example.com/"}, self.e.cfg).canonical
        r = ex.run(ExecOrder(b"o" * 16, b"t" * 16, 1, 1, c, effect_digest(c)))
        self.assertEqual((r.status, r.code), ("NOT_EXECUTED", "NONPUBLIC"))
        for bad in ("127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1"):
            ex2 = HttpExecutor(resolver=lambda h, b=bad: [b])
            self.assertEqual(ex2.run(ExecOrder(b"p" * 16, b"t" * 16, 1, 1, c, effect_digest(c))).code, "NONPUBLIC", bad)

    def test_h02_rebinding_single_resolution(self):
        from ovg.executors import ExecOrder
        from ovg.executors.net import HttpExecutor
        from ovg.g3b import canonicalise
        from ovg.g5.token import effect_digest

        calls = []

        def resolver(h):
            calls.append(h)
            return ["127.0.0.1"] if len(calls) == 1 else ["10.0.0.5"]

        ex = HttpExecutor(resolver=resolver, cafile=self.sink.cp)
        c = canonicalise(
            "HTTP", {"method": "GET", "url": "https://rebind.test:%d/" % self.sink.port}, self.e.cfg
        ).canonical
        r = ex.run(ExecOrder(b"q" * 16, b"t" * 16, 1, 1, c, effect_digest(c)))
        self.assertEqual(len(calls), 1)  # resolved exactly once
        self.assertEqual((r.status, r.code), ("NOT_EXECUTED", "NONPUBLIC"))  # loopback is non-public unless listed

    def test_h12_response_cap(self):
        self.sink.big = True
        d, c, o = self.run_({"method": "GET", "url": self.u + "/big"})
        self.assertTrue(o.result.detail["capped"])
        self.assertEqual(len(o.result.detail["body"]), 1 << 20)

    def test_tls_failure_not_executed(self):
        self.e.http.cafile = None  # system trust does not know the dev cert
        from ovg.executors.net import HttpExecutor

        ex = HttpExecutor(resolver=lambda h: ["127.0.0.1"])
        self.e.execs["HTTP"] = ex
        self.e.g7.executors["HTTP"] = ex
        d, c, o = self.run_({"method": "GET", "url": self.u + "/"})
        self.assertEqual((o.state, o.reason), ("NOT_EXECUTED", "TLS"))
        self.assertEqual(self.sink.log, [])

    def test_h16_crash_after_send(self):
        self.e.http.fault = lambda n: (_ for _ in ()).throw(RuntimeError("crash")) if n == "after_send" else None
        d, c, o = self.run_({"method": "POST", "url": self.u + "/p", "body": b"x"})
        self.assertEqual(o.state, "UNKNOWN")
        self.assertEqual(len(self.sink.log), 1)  # the server received it once
        self.e.http.fault = None
        self.assertEqual(self.e.g7.execute(d.token, c, self.e.sc.envelope).reason, "DUPLICATE")
        self.assertEqual(len(self.sink.log), 1)  # no retry


if __name__ == "__main__":
    unittest.main()
