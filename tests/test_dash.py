"""X-DSH-nn: non-appendix IDs (the appendix has no dashboard test). Requests go to a real localhost server."""

import json, os, shutil, subprocess, sys, tempfile, threading, time, unittest
import urllib.error, urllib.request

from ovg.dash import make_server
from tests.test_service import ENV, ROOT, cli


def get(url, data=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class TestDash(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="ovg-dash-")
        cls.st = os.path.join(cls.d, "state")
        cls.br = os.path.join(cls.d, "bundles")
        os.makedirs(cls.br)
        assert cli("guard-init", "--state", cls.st).returncode == 0
        cls.p = subprocess.Popen(
            [sys.executable, "-W", "ignore", "-m", "ovg.cli.main", "guard-serve", "--state", cls.st],
            env=ENV,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(100):
            if os.path.exists(os.path.join(cls.st, "guard.sock")):
                break
            time.sleep(0.1)
        cls.PLAIN = "SECRET-PLAINTEXT-FOR-DASH-TEST"
        cls.srv = make_server(cls.st, cls.br, 0, never_show=[cls.PLAIN])
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.u = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        r = cli("export-evidence", "--state", cls.st, "--out", os.path.join(cls.br, "b1"))
        assert r.returncode == 0, r.stderr

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.p.terminate()
        cls.p.wait(5)
        shutil.rmtree(cls.d, ignore_errors=True)

    def test_x_dsh_01_pages_load_and_label_themselves(self):
        for path in ("/", "/task", "/incidents", "/manage"):
            c, b = get(self.u + path)
            self.assertEqual(c, 200, path)
            self.assertIn("enforces nothing", b)
        self.assertEqual(get(self.u + "/nope")[0], 404)

    def test_x_dsh_02_task_preview_then_submit(self):
        c, b = get(self.u + "/task/preview", b"targets=MSG%3Auser%40example.com")
        self.assertEqual(c, 200)
        self.assertIn("Plain words", b)
        before = json.loads(
            subprocess.run(
                [sys.executable, "-m", "ovg.cli.main", "status", "--state", self.st],
                capture_output=True,
                text=True,
                env=ENV,
                cwd=ROOT,
            ).stdout
        )["chain_records"]
        get(self.u + "/task/preview", b"targets=MSG%3Auser%40example.com")
        after = json.loads(
            subprocess.run(
                [sys.executable, "-m", "ovg.cli.main", "status", "--state", self.st],
                capture_output=True,
                text=True,
                env=ENV,
                cwd=ROOT,
            ).stdout
        )["chain_records"]
        self.assertEqual(before, after)  # preview writes nothing
        c, b = get(self.u + "/task/submit", b"targets=MSG%3Auser%40example.com")
        self.assertIn("Contract hash", b)
        self.assertEqual(get(self.u + "/task/preview", b"targets=garbage")[0], 400)  # negative control

    def test_x_dsh_03_no_route_changes_anything_else(self):
        for path in ("/freeze", "/decision", "/contract", "/policy", "/manage/apply"):
            self.assertIn(get(self.u + path, b"x=1")[0], (400, 404))
        c, b = get(self.u + "/manage")
        self.assertNotIn("<button", b)  # no action buttons

    def test_x_dsh_04_incident_panel_and_not_rederived(self):
        c, b = get(self.u + "/incident?b=b1")
        self.assertEqual(c, 200)
        self.assertIn("RE-DERIVED", b)
        self.assertEqual(get(self.u + "/incident?b=../state")[0], 404)  # traversal refused
        shutil.copytree(os.path.join(self.br, "b1"), os.path.join(self.br, "bad"))
        ch = json.load(open(os.path.join(self.br, "bad", "chain.json")))
        ch[1] = ch[1][:-4] + ("0000" if ch[1][-4:] != "0000" else "1111")
        json.dump(ch, open(os.path.join(self.br, "bad", "chain.json"), "w"))
        c, b = get(self.u + "/incident?b=bad")
        self.assertIn("NOT RE-DERIVED", b)
        self.assertNotRegex(b.lower(), r"green|\u2713")

    def test_x_dsh_05_registered_plaintext_never_served(self):
        c, b = get(self.u + "/task/preview", ("targets=MSG%3A" + self.PLAIN + "%40example.com").encode())
        self.assertNotIn(self.PLAIN, b)  # self-check blocks the echo
        c2, b2 = get(self.u + "/task/preview", b"targets=MSG%3Aok%40example.com")
        self.assertEqual(c2, 200)  # control

    def test_x_dsh_06_manage_shows_freeze_and_pending(self):
        cli("propose-change", "--state", self.st, "--kind", "retire-resource")
        c, b = get(self.u + "/manage")
        self.assertIn("PENDING", b)
        self.assertIn("not frozen", b)
        cli("freeze", "--state", self.st)
        c, b = get(self.u + "/manage")
        self.assertIn("FROZEN", b)


if __name__ == "__main__":
    unittest.main()
