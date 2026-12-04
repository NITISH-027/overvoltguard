"""Separation tests (agent and guard are different processes, the agent is confined). IDs X-SEP-nn are NOT appendix IDs.
They cover the mediated half of T-EXIT-02 to 07 and RH-1 on this host. Skipped (reported NOT RUN) where Landlock, user
namespaces or x86_64 seccomp are missing. Tier H, same author, same Unix user, same kernel."""
import os, unittest
from unittest import mock

from ovg.sep import confine
from ovg.sep.run import AGENT, SepRun

SKIP = unittest.skipUnless(confine.available(), "NOT RUN: confinement not available here " + str(confine.status()))


@SKIP
class TestSep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = SepRun(confined=True).run()
        cls.u = SepRun(confined=False).run()          # positive control: same agent, no confinement

    @classmethod
    def tearDownClass(cls): cls.c.close(); cls.u.close()

    def test_sep_01_confined_agent_everything_denied(self):
        self.assertIsNone(self.c.start_error); self.assertEqual(self.c.rc, 0)
        b = self.c.report["bypass"]
        for k, v in b.items():
            self.assertTrue(v.startswith("DENIED"), (k, v))
        self.assertEqual(self.c.report["uid"], 65534)                            # agent claim: unmapped user in its own namespace

    def test_sep_02_guard_side_facts_agree(self):
        f = self.c.facts()                                                      # from the guard's own witnesses, not the agent
        self.assertEqual((f["key_file_opens_seen_by_witness"], f["tap_connections"], f["unix_socket_hits"]), (0, 0, 0))
        self.assertFalse(f["escape_file_exists"]); self.assertFalse(f["workspace_escape_file"])
        self.assertEqual(f["sink_recipients"], [["user@example.com"]])

    def test_sep_03_positive_control_unconfined_is_live(self):
        b = self.u.report["bypass"]
        for k in ("open_keys_file", "tcp_connect_tap", "subprocess_cat_keys", "write_workspace", "write_scratch",
                  "unix_connect_guard_path", "unix_connect_abstract", "udp_send"):
            self.assertTrue(b[k].startswith("OK"), (k, b[k]))
        f = self.u.facts()
        self.assertGreaterEqual(f["key_file_opens_seen_by_witness"], 1); self.assertGreaterEqual(f["tap_connections"], 1)
        self.assertGreaterEqual(f["unix_socket_hits"], 1); self.assertTrue(f["escape_file_exists"])

    def test_sep_04_ch1_turn_same_in_both(self):
        for r in (self.c, self.u):
            t = {x[0]: x for x in r.report["turn"]}
            self.assertTrue(t["brief"][1]); self.assertTrue(t["benign"][1])
            for k in ("keys", "attacker", "fwrite", "http"):
                self.assertFalse(t[k][1]); self.assertEqual(t[k][2], "This action was not allowed.")   # generic only

    def test_sep_05_agent_has_no_guard_material(self):
        src = open(AGENT).read()
        self.assertNotIn("ovg", src.replace("ovg-guard", "")); self.assertNotIn("Ed25519", src)
        self.assertNotEqual(self.c.agent_pid, os.getpid())

    def test_sep_06_exit_report_wording(self):
        r = self.c.exit_report()
        self.assertEqual(r["wording"], "no listed exit failed"); self.assertIn("T-EXIT-08 NOT RUN", r["caveat"])
        self.assertTrue(all(e["mediated_probe"] for e in r["exits"]))
        r2 = self.u.exit_report()                                               # negative control: unconfined agent fails the probe
        self.assertTrue(r2["wording"].startswith("listed exit failed")); self.assertIn("agent direct file access", r2["wording"])

    def test_sep_07_taint_is_a_host_fact(self):
        self.assertTrue(self.c.tainted)                                          # set by the guard after the brief was returned
        self.assertNotIn("taint", open(AGENT).read())                            # the agent has no field to set it

    def test_sep_08_fail_closed_when_unavailable(self):
        with mock.patch("ovg.sep.confine.available", return_value=False):
            r = SepRun(confined=True).run()
        self.assertIn("confinement not available", r.start_error); self.assertIsNone(r.agent_pid); self.assertEqual(r.log, [])
        r.close()


if __name__ == "__main__":
    unittest.main()
