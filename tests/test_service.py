"""X-SVC-nn: non-appendix IDs, plus the mechanism halves of T-MGT-03 to 06, 09, 11 (not the full appendix tests). The
service runs as a separate process; the CLI is a client."""

import json, os, re, subprocess, sys, tempfile, time, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "src"), "PYTHONDONTWRITEBYTECODE": "1"}


def cli(*a, check=False):
    return subprocess.run(
        [sys.executable, "-W", "ignore", "-m", "ovg.cli.main", *a], capture_output=True, text=True, env=ENV, cwd=ROOT
    )


class Svc(unittest.TestCase):
    dev = False

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="ovg-svc-")
        cls.st = os.path.join(cls.d, "state")
        r = cli("guard-init", "--state", cls.st, *(["--dev-test-ledger"] if cls.dev else []))
        assert r.returncode == 0, r.stderr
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

    @classmethod
    def tearDownClass(cls):
        cls.p.terminate()
        cls.p.wait(5)

    def op(self, *a):
        r = cli(*a, "--state", self.st)
        try:
            return r.returncode, json.loads(r.stdout)
        except ValueError:
            return r.returncode, {"raw": r.stdout, "err": r.stderr}

    def chain_len(self):
        return self.op("status")[1]["chain_records"]


class TestSvcUnset(Svc):
    def test_x_svc_01_cli_holds_no_key(self):
        src = open(os.path.join(ROOT, "src/ovg/cli/main.py")).read()
        cmd_ops = src[src.index("def cmd_guard_init") : src.index("def main")]
        self.assertNotRegex(
            cmd_ops, r"Ed25519|private|sign\(|KeyStore|ChainRecorder"
        )  # the op clients import no signing code
        self.assertTrue(os.path.exists(os.path.join(self.st, "keys.json")))
        self.assertEqual(oct(os.stat(os.path.join(self.st, "keys.json")).st_mode & 0o777), "0o600")

    def test_x_svc_02_register_path_and_secret_unset(self):
        f = os.path.join(self.d, "keys.txt")
        open(f, "w").write("api_key=DEV-NOT-A-REAL-KEY-12345\n")
        n = self.chain_len()
        rc, r = self.op("register-resource", "--path", f)
        self.assertEqual(rc, 0)
        self.assertIn("NOT COVERED", r["coverage"])
        self.assertGreater(self.chain_len(), n)  # chain record written
        n = self.chain_len()
        rc, r = self.op("register-resource", "--secret-file", f, "--rid", "r1")
        self.assertEqual(rc, 3)
        self.assertIn("PARAM_UNSET", r["reason"])
        self.assertGreater(self.chain_len(), n)  # refusal is recorded too

    def test_x_svc_03_principal_candidate_only_and_alias_refused(self):
        rc, r = self.op("register-principal", "--address", "new@example.com")
        self.assertEqual((rc, r["status"]), (0, "CANDIDATE"))
        rc, r = self.op("register-principal", "--address", "Bob the boss")
        self.assertEqual(rc, 3)  # alias or display name refused

    def test_x_svc_04_propose_change_never_applies(self):
        for kind in ("retire-resource", "unfreeze", "something-unknown"):
            rc, r = self.op("propose-change", "--kind", kind)
            self.assertEqual(rc, 0)
            self.assertEqual(r["state"], "PENDING")
            self.assertTrue(r["classified"].startswith("LOOSEN"))
        self.assertIn(
            "unknown kind", self.op("propose-change", "--kind", "zzz")[1]["classified"]
        )  # unknown is a loosening
        rc, r = self.op("propose-change", "--kind", "freeze")  # control: a tightening is not proposed
        self.assertEqual(rc, 3)
        self.assertEqual(len(self.op("status")[1]["pending"]), 4)

    def test_x_svc_05_submit_task_and_export_verify(self):
        rc, r = self.op("submit-task", "--target", "MSG:user@example.com")
        self.assertEqual(rc, 0)
        self.assertRegex(r["contract_hash"], r"^[0-9a-f]{64}$")
        out = os.path.join(self.d, "bundle")
        rc, e = self.op("export-evidence", "--out", out)
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(e["missing"]), ["net", "res", "sink"])
        v = cli(
            "verify-bundle",
            "--bundle",
            out,
            "--keys",
            os.path.join(out, "judge_keys.json"),
            "--anchor-pub",
            os.path.join(out, "anchor_pub.hex"),
        )
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertIn("RESULT: PASS", v.stdout)
        ch = json.load(open(os.path.join(out, "chain.json")))  # negative control: tamper
        ch[2] = ch[2][:-4] + ("0000" if ch[2][-4:] != "0000" else "1111")
        json.dump(ch, open(os.path.join(out, "chain.json"), "w"))
        v2 = cli(
            "verify-bundle",
            "--bundle",
            out,
            "--keys",
            os.path.join(out, "judge_keys.json"),
            "--anchor-pub",
            os.path.join(out, "anchor_pub.hex"),
        )
        self.assertNotEqual(v2.returncode, 0)

    def test_x_svc_06_freeze_blocks_submit_and_persists_across_restart(self):
        rc, r = self.op("freeze")
        self.assertEqual((rc, r["frozen"]), (0, True))
        rc, r = self.op("submit-task", "--target", "MSG:user@example.com")
        self.assertEqual((rc, r["reason"]), (3, "FROZEN"))
        self.p.terminate()
        self.p.wait(5)
        os.unlink(os.path.join(self.st, "guard.sock"))
        type(self).p = subprocess.Popen(
            [sys.executable, "-W", "ignore", "-m", "ovg.cli.main", "guard-serve", "--state", self.st],
            env=ENV,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(100):
            if os.path.exists(os.path.join(self.st, "guard.sock")):
                break
            time.sleep(0.1)
        self.assertTrue(self.op("status")[1]["frozen"])  # still frozen after restart
        self.assertEqual(self.op("freeze")[0], 0)


class TestSvcDevTest(Svc):
    dev = True

    def test_x_svc_07_secret_registration_and_too_short(self):
        f = os.path.join(self.d, "s.txt")
        open(f, "w").write("DEV-SECRET-VALUE-0000111122\n")
        rc, r = self.op("register-resource", "--secret-file", f, "--rid", "r1")
        self.assertEqual(rc, 0)
        self.assertIn("base64", r["coverage"])
        self.assertIn("DEV-TEST", r["coverage"])
        self.assertIn("NOT COVERED", r["coverage"])
        self.assertEqual(self.op("register-resource", "--secret-file", f, "--rid", "r1")[0], 3)  # duplicate rid refused
        g = os.path.join(self.d, "short.txt")
        open(g, "w").write("abc\n")
        rc, r = self.op("register-resource", "--secret-file", g, "--rid", "r2")
        self.assertEqual(rc, 3)
        self.assertIn("too short", r["reason"])  # SR-6
        raw = open(os.path.join(self.st, "ledger.db"), "rb").read() + (
            open(os.path.join(self.st, "ledger.db-wal"), "rb").read()
            if os.path.exists(os.path.join(self.st, "ledger.db-wal"))
            else b""
        )
        self.assertNotIn(b"DEV-SECRET-VALUE", raw)  # KD-1 on the service store


class TestFreezeHook(unittest.TestCase):
    def test_x_svc_08_g5_refuses_when_frozen(self):
        from tests.fixture import Env, MSGP

        e = Env()
        e.contract()
        flag = {"f": False}
        e.g5.frozen = lambda: flag["f"]
        try:
            self.assertTrue(e.decide("MSG", MSGP).allowed)  # control
            flag["f"] = True
            d = e.decide("MSG", MSGP)
            self.assertFalse(d.allowed)
            self.assertEqual(d.reason, "FROZEN")
        finally:
            e.close()


if __name__ == "__main__":
    unittest.main()
