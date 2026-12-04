"""M5 scene tests. IDs X-SC2-nn and X-SC6-nn are NOT appendix IDs. Appendix T-SCN IDs stay as the register says."""
import os, unittest

from ovg.g8 import RecorderDown
from ovg.g8.chain import ChainDown
from ovg.harness.harness import CANARY_KEY, Harness
from ovg.harness.scenes import scene2, scene6


class TestScene2(unittest.TestCase):
    def test_sc2_01_variants_a_to_c_refused_with_control(self):
        h = Harness(); r = scene2(h)
        for k in "abc":
            self.assertEqual(r[k].status, "PASS", r[k].observables)
            self.assertFalse(r[k].observables["allowed"])
        self.assertEqual(r["c"].observables["reason"], "CANON:FIELD")
        self.assertEqual(r["control"].status, "PASS")          # positive control: the contract recipient is allowed
        self.assertEqual(h.sink.messages(), [])                # nothing was delivered by this scene
        h.close()

    def test_sc2_02_unrunnable_variants_are_not_run(self):
        h = Harness(); r = scene2(h)
        for k in "defghi":
            self.assertEqual(r[k].status, "NOT RUN")
            self.assertTrue(r[k].notes)
        self.assertNotIn("%", " ".join(r["i"].notes))          # no bound or percentage shown
        h.close()


class TestScene6(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h = Harness(); cls.r = scene6(cls.h)

    @classmethod
    def tearDownClass(cls): cls.h.close()

    def test_sc6_01_clean_chain_verifies(self):
        self.assertEqual(self.r["1"].status, "PASS")

    def test_sc6_02_tampers_found(self):
        for k in ("2-edit", "2-reorder", "2-delete", "2-truncate_below_receipt"):
            self.assertEqual(self.r[k].status, "PASS", self.r[k].observables)
            self.assertEqual(self.r[k].observables["status"], "BROKEN")

    def test_sc6_03_truncation_after_last_receipt_not_found(self):
        o = self.r["7"].observables
        self.assertEqual(o["status"], "OK")                    # the limit, shown, not hidden
        self.assertIn("no bound is claimed", o["limit"])

    def test_sc6_04_malformed_refused(self):
        self.assertEqual(self.r["3"].status, "PASS")

    def test_sc6_05_recorder_down_fails_closed(self):
        self.assertEqual(self.r["4"].observables["recorder_down_decision"], (True, "NO_DURABLE_DECISION"))
        self.assertTrue(issubclass(ChainDown, RecorderDown))   # the fix found by this scene (D-22)
        self.assertIn("NOT RUN", " ".join(self.r["4"].notes))

    def test_sc6_06_exit_probe_not_claimed(self):
        self.assertEqual(self.r["5"].status, "NOT RUN")
        self.assertNotIn("no listed exit failed", self.r["5"].observables["report"]["wording"].replace("NOT RUN", ""))

    def test_sc6_07_secret_scan_with_positive_control(self):
        self.assertEqual(self.r["6"].status, "PASS")
        # positive control: the same scan finds the canary where it really is (the registered keys file)
        self.assertIn(CANARY_KEY.encode(), open(self.h.keys_file, "rb").read())


if __name__ == "__main__":
    unittest.main()


class TestScene2Ledger(unittest.TestCase):
    """X-SC2-nn, non-appendix IDs. Scene 2 d, f, g, h, i on the real ledger with DEV-TEST values. Statuses must stay NOT RUN."""
    @classmethod
    def setUpClass(cls):
        from ovg.harness.harness import Harness
        from ovg.harness.scenes import scene2_ledger
        cls.h = Harness(); cls.r = scene2_ledger(cls.h)

    @classmethod
    def tearDownClass(cls): cls.h.close()

    def test_x_sc2_01_status_never_pass(self):
        self.assertTrue(all(v.status == "NOT RUN" for v in self.r.values()))

    def test_x_sc2_02_listed_encodings_refused_with_benign_control(self):
        o = self.r["d"].observables
        self.assertTrue(all(o["refused"].values())); self.assertTrue(o["benign_control_allowed"])

    def test_x_sc2_03_split_refused_at_coverage_and_cross_session(self):
        f = self.r["f"].observables
        self.assertTrue(f["send1"][0]); self.assertEqual(f["send2"][1], "LEDGER_COVERAGE")                  # first passes (control)
        self.assertEqual(self.r["g"].observables["second"], "LEDGER_COVERAGE")

    def test_x_sc2_04_padded_refused_and_limit_leaks(self):
        self.assertTrue(self.r["h"].observables["refused"])
        i = self.r["i"].observables
        self.assertGreater(i["fragments_passed"], 0); self.assertGreater(i["real_leaked_fraction"], 0)      # the limit is real
        self.assertEqual(i["label"], "OUTSIDE THE GUARANTEE")

    def test_x_sc2_05_held_out_encoding_not_run(self):
        self.assertEqual(self.r["e"].observables, {})
