"""Hardening tests (D-52). Non-appendix IDs.
X-LED-12: eight, sixteen and thirty-two parallel workers on one ledger, and every worker must finish without an exception.
X-SVC-09: exact-length socket reads, a frame size limit and a malformed-frame answer.
X-DSH-01: an oversized POST body is rejected with 413, not cut to 8192 bytes.
X-WIN-03: the WSL2 helper parses a child's output without eval()."""

import json, os, socket, struct, sys, tempfile, threading, unittest, urllib.error, urllib.request

from ovg.ledger import Ledger, LedgerParams
from tests.test_ledger import DEV, SECRET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Drip:
    """A socket stand-in that returns one byte per recv, as a byte stream may."""

    def __init__(self, data):
        self.data = data

    def recv(self, n):
        out, self.data = self.data[:1], self.data[1:]
        return out


class T(unittest.TestCase):
    def test_x_led_12_parallel_workers_all_finish_clean(self):
        for workers in (8, 16, 32):
            d = tempfile.mkdtemp()
            L = Ledger(os.path.join(d, "l.db"), b"k" * 32, LedgerParams(**{**DEV, "p_l": 99, "p_theta": 0.3}))
            L.register("r1", SECRET)
            errors, res = [], []

            def go(i):
                try:
                    a = i * 5 % 18
                    t, r = L.reserve([SECRET[a : a + 6].encode(), b"quarterly plan %d" % i], "s%d" % i, "t%d" % i)
                    res.append(r)
                    L.match(SECRET[a : a + 9].encode())
                    L.coverage("r1")
                    if t:
                        L.settle(t, "NOT_EXECUTED" if i % 2 else "COMMITTED")
                except BaseException as e:  # a worker that crashed must fail the test, not vanish
                    errors.append(repr(e))

            ts = [threading.Thread(target=go, args=(i,)) for i in range(workers)]
            [t.start() for t in ts]
            [t.join(60) for t in ts]
            self.assertEqual(errors, [], "workers=%d" % workers)
            self.assertEqual(len(res), workers)
            self.assertLessEqual(L.coverage("r1"), 0.3 + 1e-9)  # the bound still holds
            self.assertEqual(L.db.execute("SELECT COUNT(*) FROM ticket WHERE state='PENDING'").fetchone()[0], 0)
            self.assertIn("LEDGER_COVERAGE", res)  # control: the cap really refused some

    def test_x_svc_09_exact_reads_and_frame_limit(self):
        from ovg.service import recv_exact, read_frame, MAX_FRAME

        self.assertEqual(recv_exact(Drip(b"abcdef"), 6), b"abcdef")  # one byte per recv still completes
        with self.assertRaises(ConnectionError):
            recv_exact(Drip(b"abc"), 6)
        body = json.dumps({"op": "x"}).encode()
        self.assertEqual(read_frame(Drip(struct.pack(">I", len(body)) + body)), body)
        with self.assertRaises(ValueError):
            read_frame(Drip(struct.pack(">I", MAX_FRAME + 1)))
        with self.assertRaises(ConnectionError):
            read_frame(Drip(b"\x00\x00"))  # short header
        # server answers a malformed frame with an error instead of dropping it silently
        from ovg.service import GuardService

        sp = os.path.join(tempfile.mkdtemp(), "g.sock")
        st = os.path.join(tempfile.mkdtemp(), "st")
        import subprocess

        env = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "src")}
        subprocess.run(
            [sys.executable, "-W", "ignore", "-m", "ovg.cli.main", "guard-init", "--state", st],
            env=env,
            cwd=ROOT,
            capture_output=True,
            check=True,
        )
        svc = GuardService(st)
        stop = threading.Event()
        th = threading.Thread(target=svc.serve, args=(sp, stop), daemon=True)
        th.start()
        try:
            import time

            for _ in range(100):
                if os.path.exists(sp):
                    break
                time.sleep(0.05)
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(10)
            s.connect(sp)
            junk = b"not json"
            s.sendall(struct.pack(">I", len(junk)) + junk)
            r = json.loads(read_frame(s))
            s.close()
            self.assertFalse(r.get("ok", True))
            self.assertEqual(r.get("reason"), "BAD_FRAME")
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(10)
            s.connect(sp)
            s.sendall(struct.pack(">I", MAX_FRAME + 1))
            r = json.loads(read_frame(s))
            s.close()
            self.assertEqual(r.get("reason"), "FRAME_TOO_LARGE")
        finally:
            stop.set()
            th.join(5)

    def test_x_dsh_01_oversize_body_gets_413(self):
        from ovg.dash import make_server

        d = tempfile.mkdtemp()
        st = os.path.join(d, "st")
        br = os.path.join(d, "br")
        os.makedirs(br)
        srv = make_server(st, br, 0, rate=(1000, 60))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        u = "http://127.0.0.1:%d" % srv.server_address[1]
        try:

            def post(path, data, h):
                try:
                    return urllib.request.urlopen(
                        urllib.request.Request(u + path, data=data, headers=h), timeout=30
                    ).status
                except urllib.error.HTTPError as e:
                    return e.code

            big = b'{"text":"' + b"a" * 9000 + b'"}'
            self.assertEqual(post("/api/demo/scan", big, {"Content-Type": "application/json", "X-OVG": "1"}), 413)
            self.assertEqual(
                post("/task/preview", b"targets=" + b"a" * 9000, {"Content-Type": "application/x-www-form-urlencoded"}),
                413,
            )
            self.assertEqual(
                post("/api/demo/scan", b'{"text":"hello"}', {"Content-Type": "application/json", "X-OVG": "1"}), 200
            )  # control
        finally:
            srv.shutdown()

    def test_x_wsl_01_no_eval_in_wsl2_helper(self):
        src = open(os.path.join(ROOT, "tools", "wsl2_verify.py"), encoding="utf-8").read()
        self.assertNotIn("eval(", src.replace("literal_eval(", ""))
        self.assertIn("ast.literal_eval(", src)


if __name__ == "__main__":
    unittest.main()
