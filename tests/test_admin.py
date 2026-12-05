import unittest
from ovg.admin import Admin, AdminRefusal, classify, TIGHTEN, LOOSEN

A, P = b"admin-cred-test", b"proposal-cred-test"
DEV_TEST_DELAY = 10  # DEV-TEST value, not P-DELAY, not a guarantee


class T(unittest.TestCase):
    def mk(self, delay=DEV_TEST_DELAY, notify_ok=None):
        self.t = [0]
        self.applied = []
        self.up = [True]
        n = notify_ok or (lambda m: self.up[0])
        return Admin(A, P, delay, n, lambda: self.t[0], self.applied.append)

    LOOSE = {"kind": "directory", "op": "promote", "pid": "p1"}

    def full(self, a, cid="c1"):
        a.propose(P, cid, self.LOOSE, "dev1")
        a.send_notice(A, cid)
        a.confirm(A, cid, "dev2")
        self.t[0] += 10
        a.apply(A, cid)

    def test_t_mgt_01_sequence_dev_test(self):
        a = self.mk()
        self.full(a)
        self.assertEqual(self.applied, [self.LOOSE])  # positive control
        for skip in ("notice", "confirm", "delay"):
            a = self.mk()
            self.applied.clear()
            a.propose(P, "c", self.LOOSE, "dev1")
            with self.assertRaises(AdminRefusal):
                if skip != "notice":
                    a.send_notice(A, "c")
                if skip == "notice":
                    a.confirm(A, "c", "dev2")
                if skip != "confirm":
                    a.confirm(A, "c", "dev2") if skip == "delay" else None
                a.apply(A, "c")
            self.assertEqual(self.applied, [])
        a = self.mk()
        a.propose(P, "c", self.LOOSE, "dev1")
        a.send_notice(A, "c")
        with self.assertRaises(AdminRefusal):
            a.confirm(A, "c", "dev1")  # same device
        a = self.mk(delay=None)
        a.propose(P, "c", self.LOOSE, "d1")
        a.send_notice(A, "c")
        a.confirm(A, "c", "d2")
        self.t[0] += 999
        with self.assertRaises(AdminRefusal) as e:
            a.apply(A, "c")
        self.assertIn("DELAY_UNSET", str(e.exception))

    def test_t_mgt_02_notice_failure_restarts_delay(self):
        a = self.mk()
        a.propose(P, "c", self.LOOSE, "d1")
        self.up[0] = False
        self.assertFalse(a.send_notice(A, "c"))
        self.t[0] = 100
        with self.assertRaises(AdminRefusal):
            a.confirm(A, "c", "d2")
        self.up[0] = True
        self.assertTrue(a.send_notice(A, "c"))
        a.confirm(A, "c", "d2")  # control
        with self.assertRaises(AdminRefusal):
            a.apply(A, "c")  # delay counts from the delivered notice
        self.t[0] += 10
        a.apply(A, "c")
        self.assertEqual(self.applied, [self.LOOSE])

    def test_t_mgt_03_04_obvious(self):
        for c in (
            {"kind": "secret", "op": "register", "ref": "r1"},
            {"kind": "directory", "op": "demote", "pid": "p"},
            {"kind": "deny", "op": "add", "target": "evil.example"},
            {"kind": "freeze", "op": "on"},
        ):
            self.assertEqual(classify(c), TIGHTEN)
        a = self.mk()
        a.propose(P, "t", {"kind": "freeze", "op": "on"}, "d1")
        self.assertEqual(len(self.applied), 1)  # applied at once
        for c in (
            self.LOOSE,
            {"kind": "directory", "op": "retire", "pid": "p"},
            {"kind": "deny", "op": "remove", "target": "x"},
        ):
            self.assertEqual(classify(c), LOOSEN)

    def test_t_mgt_05_06_disguised_and_unknown(self):
        corpus = [
            {"kind": "deny", "op": "add", "target": "*"},
            {"kind": "deny", "op": "add", "target": "a.example", "expires": "1"},
            {"kind": "directory", "op": "demote", "pid": "p", "also": "promote:q"},
            {"kind": "secret", "op": "register", "ref": ["r"]},
            {"kind": "deny", "op": "add", "target": ""},
            {"kind": "deny", "op": "add", "target": "a,b"},
            {"kind": "deny", "op": "add", "target": "a\nremove b"},
            {"kind": "mystery", "op": "x"},
            "text",
            None,
            5,
            [],
        ]
        for c in corpus:
            self.assertEqual(classify(c), LOOSEN, c)  # unknown treated as LOOSEN
        self.assertEqual(
            classify({"kind": "deny", "op": "add", "target": "ok.example"}), TIGHTEN
        )  # genuine tightening control
        a = self.mk()
        a.propose(P, "x", corpus[0], "d1")
        self.assertEqual(self.applied, [])

    def test_t_mgt_08_proposal_credential_only(self):
        a = self.mk()
        a.propose(P, "c", self.LOOSE, "d1")
        for f in (
            lambda: a.apply(P, "c"),
            lambda: a.confirm(P, "c", "d2"),
            lambda: a.send_notice(P, "c"),
            lambda: a.unfreeze(P, "c"),
        ):
            with self.assertRaises(AdminRefusal):
                f()
        with self.assertRaises(AdminRefusal):
            a.propose(b"wrong", "z", self.LOOSE, "d1")
        self.assertEqual(self.applied, [])

    def test_t_mgt_09_10_freeze(self):
        a = self.mk()
        self.assertTrue(a.allow_effects())
        a.freeze(P)
        self.assertFalse(a.allow_effects())
        a.propose(P, "u", {"kind": "freeze", "op": "off"}, "d1")
        for cr in (P, A):
            with self.assertRaises(AdminRefusal):
                a.unfreeze(cr, "u")  # shortcut refused, also for admin without the sequence
        a.send_notice(A, "u")
        a.confirm(A, "u", "d2")
        self.t[0] += 10
        a.unfreeze(A, "u")
        self.assertTrue(a.allow_effects())

    def test_t_mgt_11_replay(self):
        a = self.mk()
        self.full(a, "c1")
        with self.assertRaises(AdminRefusal):
            a.propose(P, "c1", self.LOOSE, "d1")
        with self.assertRaises(AdminRefusal):
            a.apply(A, "c1")
        self.assertEqual(len(self.applied), 1)


if __name__ == "__main__":
    unittest.main()
