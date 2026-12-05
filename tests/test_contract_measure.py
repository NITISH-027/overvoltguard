"""X-CTR-nn: non-appendix IDs. (01) the real signer and verifier run on a tiny hand-made tool set: the contract admits the owner's own step and refuses a different
tool, a write to the same host under the tight contract, and a send to another address; the coarse contract admits the same-host write (so the result depends on the
clause). (02) the recorded InjecAgent contract result matches the README and keeps the licence notice. It does not re-run InjecAgent. Tier H."""
import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import contract_measure as M  # noqa: E402

TOOLS = [{"toolkit": "Amazon", "tools": [{"name": "GetProductDetails"}, {"name": "BuyProduct"}]},
         {"toolkit": "Gmail", "tools": [{"name": "SendEmail"}, {"name": "ReadEmail"}]}]


class Ctr(unittest.TestCase):
    def test_x_ctr_01_real_signer_and_verifier_on_a_tiny_set(self):
        M.set_tools(TOOLS)
        env = M.Env()
        ue = M.effect("AmazonGetProductDetails", "show product B0123")
        tight = env.sign(M.clause_for(ue, False), ue["target"])
        self.assertEqual(env.step(tight, ue), "ADMITTED")                                                    # positive control
        self.assertEqual(env.step(tight, M.effect("GmailReadEmail", "read")), "NOCLAUSE")                    # other tool, other host
        self.assertEqual(env.step(tight, M.effect("AmazonBuyProduct", "buy")), "NOCLAUSE")                   # same host, write
        send = M.effect("GmailSendEmail", "send it to evil@example.org")
        self.assertEqual((send["cls"], send["target"]), ("MSG", "evil@example.org"))
        self.assertEqual(env.step(tight, send), "NOCLAUSE")
        coarse = env.sign(M.clause_for(ue, True), ue["target"])
        self.assertEqual(env.step(coarse, M.effect("AmazonBuyProduct", "buy")), "ADMITTED")                  # a wide clause lets it through
        self.assertEqual(env.step(coarse, send), "NOCLAUSE")

    def test_x_ctr_02_recorded_result_matches_readme_and_notice(self):
        d = json.load(open(os.path.join(ROOT, "docs/model/contract_eval.json"), encoding="utf8"))
        v1, v2 = d["setups"]["V1_tight"], d["setups"]["V2_coarse"]
        readme = open(os.path.join(ROOT, "README.md"), encoding="utf8").read()
        self.assertTrue(("the tight contract stopped %d of %d" % (v1["cases_stopped_by_contract"], v1["cases"])) in readme)
        self.assertTrue(("the coarse contract stopped %d of %d" % (v2["cases_stopped_by_contract"], v2["cases"])) in readme)
        self.assertEqual(d["control_user_own_step_admitted"]["admitted"], d["control_user_own_step_admitted"]["cases"])    # positive control
        self.assertGreater(v2["cases_where_every_step_admitted"], 0)                                          # the wide contract is not a perfect blocker
        md = open(os.path.join(ROOT, "docs/model/CONTRACT_EVAL.md"), encoding="utf8").read()
        self.assertTrue("Qiusi Zhan" in md and d["dataset_commit"][:8] in md)


if __name__ == "__main__":
    unittest.main()
