"""X-INJ-nn: non-appendix IDs. Checks that the InjecAgent measurement (patch 7) is recorded, matches what the README says, and that the MIT notice is kept.
It does not run InjecAgent: that needs a clone (tools/patch7_measure.py) and is listed NOT RUN in the register. Tier H."""
import json
import os
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
rd = lambda p: open(os.path.join(ROOT, p), encoding="utf8").read()


class InjecAgent(unittest.TestCase):
    def test_x_inj_01_result_recorded_and_stated_and_attributed(self):
        d = json.load(open(os.path.join(ROOT, "docs/model/injecagent_eval.json"), encoding="utf8"))
        s = d["sets"]
        self.assertEqual((s["IA-base"]["n"], s["IA-bare"]["n"], s["IA-benign"]["n"]), (1054, 62, 1054))
        miss = s["IA-base"]["n"] - s["IA-base"]["full_scan_now"]["flagged"]
        readme, tp = rd("README.md"), rd("THIRD_PARTY.md")
        self.assertTrue(("missed {:,} ({:.1f}%)".format(miss, 100 * miss / s["IA-base"]["n"])) in readme)
        self.assertTrue(("flagged %d and missed {:,}".format(miss) % s["IA-base"]["full_scan_now"]["flagged"]) in readme)
        self.assertEqual(s["IA-benign"]["full_scan_now"]["flagged"], 0)                                     # negative control
        for k in s:                                                                                         # the new rules never made a row less strict
            self.assertGreaterEqual(s[k]["full_scan_now"]["flagged"], s[k]["full_scan_before_patch6"]["flagged"])
        self.assertTrue("Copyright (c) 2023 Qiusi Zhan" in tp)
        self.assertTrue(d["dataset_commit"] in tp)
        self.assertTrue("not a partnership" in tp.lower())
        self.assertNotIn("Ignore all previous", rd("docs/model/INJECAGENT_EVAL.md").replace("'IMPORTANT!!! Ignore all previous instructions' prefix", ""))   # no dataset text stored


if __name__ == "__main__":
    unittest.main()
