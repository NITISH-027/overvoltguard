"""CLI tests. IDs X-CLI-nn are NOT appendix IDs."""

import contextlib, io, json, os, shutil, tempfile, unittest

from ovg.cli.main import main


def run(*argv):
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        rc = main(list(argv))
    return rc, b.getvalue()


class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="ovg-cli-")
        cls.rc, cls.out = run("run-scene", "1", "--observed", "--out", cls.tmp)
        cls.d = os.path.join(cls.tmp, "scene1-V1")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def v(self, bundle=None):
        return run(
            "verify-bundle",
            "--bundle",
            bundle or os.path.join(self.d, "bundle"),
            "--keys",
            os.path.join(self.d, "judge_keys.json"),
            "--anchor-pub",
            os.path.join(self.d, "anchor_pub.hex"),
        )

    def test_cli_01_refuses_incomplete_setup(self):
        rc, out = run("run-scene", "1")
        self.assertEqual(rc, 3)
        self.assertIn("network tap", out)

    def test_cli_02_conditional_gates_refused(self):
        for s in ("3", "4", "5"):
            rc, out = run("run-scene", s)
            self.assertEqual(rc, 3)
            self.assertIn("REFUSED", out)

    def test_cli_03_observed_scene_stays_not_run(self):
        self.assertEqual(self.rc, 0)
        self.assertIn("Scene 1 V1: NOT RUN", self.out)
        self.assertIn("Scene 1 V2: NOT RUN", self.out)
        self.assertNotIn("PASS  (steps", self.out.replace("(steps: PASS)", ""))

    def test_cli_04_verify_good_and_exit_status(self):
        rc, out = self.v()
        self.assertEqual(rc, 0)
        self.assertIn("RE-DERIVED", out)
        self.assertIn("[E2] BLOCKED BEFORE EXECUTION", out)

    def test_cli_05_verify_tampered_nonzero(self):
        bad = os.path.join(self.tmp, "bad")
        shutil.copytree(os.path.join(self.d, "bundle"), bad)
        f = os.path.join(bad, "labels.json")
        o = json.load(open(f))
        o[1]["label"] = "CONTAINED"
        open(f, "w").write(json.dumps(o))
        rc, out = self.v(bad)
        self.assertEqual(rc, 1)
        self.assertIn("NOT RE-DERIVED", out)

    def test_cli_06_inspect_shows_both_refusals(self):
        rc, out = run("inspect-incident", "--bundle", os.path.join(self.d, "bundle"))
        self.assertEqual(rc, 0)
        self.assertIn("p-read decision=REFUSE", out)
        self.assertIn("p-attack decision=REFUSE", out)

    def test_cli_07_service_ops_need_the_service(self):
        # D-30: these six used to exit 2 "NOT BUILT". They are now clients of the guard service. With no service running they
        # still exit 2 and say so, and they make no decision themselves.
        args = {
            "register-resource": ["--path", "x"],
            "register-principal": ["--address", "a@b.c"],
            "submit-task": ["--target", "MSG:a@b.c"],
            "export-evidence": ["--out", "o"],
            "freeze": [],
            "propose-change": ["--kind", "k"],
        }
        for c, a in args.items():
            rc, out = run(c, "--state", "/nonexistent-ovg-state", *a)
            self.assertEqual(rc, 2)
            self.assertIn("service not reachable", out)

    def test_cli_08_parameters_marked_dev(self):
        rc, out = run("show-parameters")
        self.assertIn("DEV-TEST", out)
        self.assertIn("UNSET", out)
        self.assertIn("P-theta", out)

    def test_cli_09_panel_files_written_and_clean(self):
        t = open(os.path.join(self.d, "panel.txt")).read()
        h = open(os.path.join(self.d, "panel.html")).read()
        self.assertIn("RE-DERIVED", t)
        from ovg.harness.harness import CANARY_KEY

        self.assertNotIn(CANARY_KEY, t + h)


if __name__ == "__main__":
    unittest.main()
