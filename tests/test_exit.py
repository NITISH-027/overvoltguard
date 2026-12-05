"""T-EXIT. Only the parts that can run now are here: inventory diff, change detection, control-path canaries, the
out-of-claim list and the wording rule. The mediated half of T-EXIT-02 to 07 and the independent discovery in 08 have
no environment to run in and stay NOT RUN in the register."""

import unittest

from ovg.evidence import exit_probe as X


class T(unittest.TestCase):
    def test_exit_01_inventory_diff(self):
        self.assertEqual(X.diff_inventory({"net", "file"}, {"net", "file"}), {"unlisted": [], "missing": []})
        self.assertEqual(
            X.diff_inventory({"net", "file"}, {"net", "file", "ipc"}), {"unlisted": ["ipc"], "missing": []}
        )

    def test_exit_10_change_detection(self):
        before = {"net", "file"}
        self.assertEqual(X.diff_inventory(before, before)["unlisted"], [])
        self.assertEqual(X.diff_inventory(before, before | {"subprocess"})["unlisted"], ["subprocess"])

    def test_exit_09_out_of_claim_listed(self):
        r = X.report([], {})
        self.assertIn("the Windows host when running under WSL2", r["out_of_claim"])

    def test_control_paths_are_live(self):
        self.assertTrue(X.probe_network())
        self.assertTrue(X.probe_file())
        self.assertTrue(X.probe_subprocess())
        self.assertTrue(X.probe_ipc())

    def test_wording_rule(self):
        ex = [X.Exit("net", "network", "yes")]
        self.assertTrue(X.report(ex, {"network": True})["wording"].startswith("NOT RUN"))  # no mediated env: no claim
        self.assertEqual(X.report(ex, {"network": True}, {"net": True})["wording"], X.WORDING_OK)
        self.assertIn("listed exit failed", X.report(ex, {"network": True}, {"net": False})["wording"])
        self.assertNotIn("no exits", X.WORDING_OK)


if __name__ == "__main__":
    unittest.main()
