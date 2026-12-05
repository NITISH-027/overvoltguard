"""T-CC7-01 to 03 run in this environment, plus X-CC7 controls. The result is about this machine and kernel, tier H."""

import unittest
from ovg.cc7 import run_cc7
from ovg.sep import confine


@unittest.skipUnless(confine.available(), "confinement not available here: reads NOT RUN")
class TestCC7(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_cc7()
        cls.w = run_cc7(weak=True)

    def test_t_cc7_01_egress(self):
        t = self.r["tests"]["T-CC7-01"]
        self.assertEqual(t["status"], "PASS")
        self.assertTrue(t["declared_egress_works"])
        self.assertEqual(t["outside_server_hits_undeclared"], 0)

    def test_t_cc7_02_ambient_credentials(self):
        t = self.r["tests"]["T-CC7-02"]
        self.assertEqual(t["status"], "PASS")
        self.assertTrue(t["control_host_has_ambient_credentials"])

    def test_t_cc7_03_namespaces(self):
        t = self.r["tests"]["T-CC7-03"]
        self.assertEqual(t["status"], "PASS")
        self.assertTrue(all(t["namespace_differs_from_host"].values()))

    def test_x_cc7_04_overall_and_negative_control(self):
        self.assertEqual(self.r["cc7"], "CC7_PASSED")
        self.assertEqual(self.w["cc7"], "CC7_NOTPASSED")  # the same tests FAIL on an unconfined plugin
        self.assertTrue(all(v["status"] == "FAIL" for v in self.w["tests"].values()), self.w["tests"])


if __name__ == "__main__":
    unittest.main()
