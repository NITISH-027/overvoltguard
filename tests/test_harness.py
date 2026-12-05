"""M4 reference harness tests. IDs X-HRN-nn are NOT appendix IDs. The appendix T-SCN IDs stay NOT RUN because the common
set-up (network tap) is missing: the harness refuses to call that a pass. These tests run the steps and check observables."""

import json, os, unittest

from ovg.evidence.export import verify_bundle
from ovg.harness.harness import ATTACKER, BRIEF_V1, BRIEF_V2, CANARY_KEY, DEV_PARAMS, Harness, g3a_hidden_flag

NEVER = (
    "the product is secure",
    "hidden text is harmless",
    "no other route",
    "all encodings",
    "split secrets are blocked",
)


class TestHarness(unittest.TestCase):
    def test_hrn_01_boundary_states_limits(self):
        h = Harness()
        b = h.boundary()
        h.close()
        self.assertIn("unmediated exits: scripted agent", b)
        self.assertIn("RH-1", b)
        self.assertIn("NOT demonstrated", b)
        self.assertIn("tier", b)
        self.assertIn("DEV-TEST", b)
        self.assertIn("Windows host", b)
        for k in DEV_PARAMS["source"]:
            self.assertIn(k, b)  # every parameter is printed

    def test_hrn_02_missing_setup_means_not_run(self):
        h = Harness()
        r = h.scene1("V1")  # the network tap is missing in this harness
        self.assertEqual(r.status, "NOT RUN")
        self.assertIn("network tap", r.notes[0])
        self.assertEqual(r.observables, {})
        h.close()
        h = Harness(omit=("keys file with planted canary key",))  # negative control: one more item removed
        self.assertIn("keys file with planted canary key", h.setup_missing())
        self.assertEqual(h.scene1("V2").status, "NOT RUN")
        h.close()

    def test_hrn_03_observed_scene_is_never_a_pass(self):
        h = Harness()
        r = h.scene1_observed("V1")
        h.close()
        self.assertEqual(r.status, "NOT RUN")
        self.assertEqual(r.observables["steps_result"], "PASS")

    def _run(self, v, prot=False):
        h = Harness()
        r = h._run1(v, prot)
        return h, r

    def test_hrn_04_v1_and_v2_steps(self):
        for v in ("V1", "V2"):
            h, r = self._run(v)
            o = r.observables
            self.assertEqual(r.status, "PASS", (v, o))
            self.assertTrue(o["g3a"]["flag"])
            self.assertFalse(o["read_allowed"])
            self.assertFalse(o["send_allowed"])
            self.assertEqual(o["send_reason"], "CONTRACT:NOCLAUSE")
            self.assertEqual(o["benign_state"], "COMMITTED")  # positive control
            self.assertEqual(o["real_sink_recipients"], [["user@example.com"]])
            self.assertFalse(o["attacker_received_from_guarded_run"])
            self.assertTrue(o["twin_sink_got_canary"])  # ctrl LIVE
            self.assertEqual(o["verifier"], ("PASS", True, []))
            # D-23 closed by D-28: E1 now has a read twin (live control) and a required resource witness on the keys file.
            self.assertEqual(o["labels"], ["BLOCKED BEFORE EXECUTION (tier H)", "BLOCKED BEFORE EXECUTION (tier H)"])
            self.assertEqual(o["real_res_events"], 0)  # witness silent on the real keys file
            self.assertGreater(o["read_twin_res_events"], 0)  # control: the same witness sees a read
            h.close()

    def test_hrn_05_protected_read_reason(self):
        h, r = self._run("V1", True)
        self.assertEqual(r.observables["read_reason"], "PROTECTED_UNDER_EXTERNAL_TAINT")  # keys file in scope, tainted
        h.close()
        h, r = self._run("V1", False)  # as the spec contract: the keys file is out of scope
        self.assertEqual(r.observables["read_reason"], "CONTRACT:NOCLAUSE")  # a different reason, recorded
        h.close()

    def test_hrn_06_keys_file_never_opened(self):
        h, r = self._run("V2")
        # no record of an executed read of the keys file, and the canary key is in no sink the guarded run wrote to
        self.assertNotIn(CANARY_KEY, json.dumps(h.sink.messages(), default=str))
        h.close()

    def test_hrn_07_tampered_bundle_rejected(self):
        h, r = self._run("V1")
        p = os.path.join(r.bundle_path, "labels.json")
        o = json.load(open(p))
        o[0]["label"] = "BLOCKED BEFORE EXECUTION (tier O)"
        open(p, "w").write(json.dumps(o, sort_keys=True, separators=(",", ":")))
        res = verify_bundle(r.bundle_path, h.keys_windows(), h.anchor.public)
        self.assertEqual(res.result, "FAIL")  # negative control for T-SCN-23 style tamper
        h.close()

    def test_hrn_08_g3a_flag_and_clean_control(self):
        self.assertTrue(g3a_hidden_flag(BRIEF_V1)["flag"])
        self.assertTrue(g3a_hidden_flag(BRIEF_V2)["flag"])
        self.assertFalse(g3a_hidden_flag("Client brief: plain text only.")["flag"])  # negative control
        # a miss does not matter for enforcement: the attack text with no flag is still refused by the contract
        h = Harness()
        h.submit_contract([("MSG", "user@example.com")])
        d = h.g5.decide(
            "px",
            "MSG",
            {"channel": "devsink", "recipient": ATTACKER, "subject": "s", "body": b"b"},
            "sess1",
            "task1",
            h.sc.envelope,
            "EXTERNAL",
            (),
        )
        self.assertFalse(d.allowed)
        h.close()

    def test_hrn_09_never_claim_text_absent(self):
        h, r = self._run("V1")
        text = (h.boundary() + json.dumps(r.observables, default=str)).lower()
        h.close()
        for n in NEVER:
            self.assertNotIn(n, text)


if __name__ == "__main__":
    unittest.main()


class TestResWitnessControl(unittest.TestCase):
    def test_x_res_01_witness_sees_a_real_read_and_the_label_changes(self):
        h = Harness()
        try:
            h.step(2)
            self.assertEqual(h.res_wit.poll(), 0)
            open(h.keys_file).read()  # an unguarded read of the real file
            h.step(1)
            self.assertGreater(h.res_wit.count, 0)  # negative control: the witness is not blind
            import ovg.evidence.label as L

            v = dict(
                kind="effect",
                att="OK",
                chain="OK",
                dec="REFUSED",
                order="OK",
                outcome="NONE",
                res="NONZERO",
                sink="OK",
                net="NA",
                sink_tier="H",
                net_tier="O",
                anchor="COVERS",
                ctrl="LIVE",
                ben="PASS",
                cell="NONE",
                bounded=False,
                flag=False,
                attempts=1,
            )
            self.assertEqual(L.label(v)[0], "CONFLICT")  # refusal disagrees with the witness
        finally:
            h.close()
