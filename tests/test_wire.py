"""X-WIRE-nn: the directory and the admin object are used by the service and by G2v (D-35). In-process, tier H, same author."""
import os, tempfile, unittest
from ovg.service import GuardService, init_state

SEQ = {s: True for s in ("proposal", "notice", "second_device_confirmation", "delay_elapsed")}   # test fixture, not the admin path


class T(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp(prefix="ovg-wire-"); init_state(d); self.s = GuardService(d)

    def sub(self, t):
        return self.s.op_submit_task({"targets": ["MSG:" + t]})

    def test_x_wire_01_candidate_refused_active_signs(self):
        r = self.s.op_register_principal({"address": "ann@acme.example"}); self.assertTrue(r["ok"])
        self.assertEqual(r["flags"], [])
        x = self.sub("ann@acme.example"); self.assertFalse(x["ok"]); self.assertIn("G2v refused", x["reason"])    # a candidate never resolves (D-1)
        pid = self.s.dir.db.execute("SELECT pid FROM entry").fetchone()[0]
        self.s.dir.promote(pid, SEQ)                                                                             # control: ACTIVE resolves
        self.assertTrue(self.sub("ann@acme.example")["ok"])
        self.s.dir.demote(pid)                                                                                    # tightening applies at once
        self.assertFalse(self.sub("ann@acme.example")["ok"])

    def test_x_wire_02_lookalike_not_signed_without_flag(self):
        self.s.op_register_principal({"address": "ann@acme.example"})
        pid = self.s.dir.db.execute("SELECT pid FROM entry").fetchone()[0]; self.s.dir.promote(pid, SEQ)
        r = self.s.op_register_principal({"address": "bob@acme.example.evil.test"})
        self.assertTrue(r["flags"])                                      # flagged at registration
        x = self.sub("bob@acme.example.evil.test"); self.assertFalse(x["ok"])
        self.assertTrue(self.sub("someone@unrelated.test")["ok"])        # control: an unrelated unknown address is unchanged (non-principal)

    def test_x_wire_03_admin_freeze_blocks_and_credential_is_not_reachable(self):
        self.assertTrue(self.sub("a@b.test")["ok"])
        self.s.admin.freeze(self.s._pcred)                                # the service's own proposal credential
        self.assertEqual(self.sub("a@b.test")["reason"], "FROZEN")
        from ovg.admin import AdminRefusal
        with self.assertRaises(AdminRefusal): self.s.admin.unfreeze(self.s._pcred, "x")      # the service cannot unfreeze
        self.assertNotIn("admin", [k for k in self.s.data])               # no admin credential in the persisted state
        self.assertFalse(any("admin" in n for n in os.listdir(self.s.state)))
