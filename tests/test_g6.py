"""T-PIN-01 to 03 against the real G5 gate. The tool backend is a counting double (tier H, in-process)."""

import unittest
from ovg.g6 import G6, PinRefusal
from tests.fixture import Env, MSGP


class Backend:
    def __init__(self):
        self.manifest = b'{"tool":"calc","args":["x"]}'
        self.calls = 0

    def read(self):
        return self.manifest

    def call(self):
        self.calls += 1


class TestPins(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.e.contract()
        self.g6 = G6()
        self.e.g5.g6 = self.g6
        self.b = Backend()
        self.g6.approve("calc", self.b.manifest, admin=True)

    def tearDown(self):
        self.e.close()

    def go(self, read=None):
        d = self.e.g5.decide(
            "p", "MSG", MSGP, "sess1", "task1", self.e.sc.envelope, "CLEAN", (), None, "calc", read or self.b.read
        )
        if d.allowed:
            self.b.call()
        return d

    def test_t_pin_01_changed_manifest(self):
        d = self.go()
        self.assertTrue(d.allowed)
        self.assertEqual(self.b.calls, 1)  # control: unchanged works
        self.b.manifest = b'{"tool":"calc","args":["x","y"]}'
        d = self.go()
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "PIN:MISMATCH")
        self.assertIsNone(d.token)
        self.assertEqual(self.b.calls, 1)  # backend counter did not move
        self.b.manifest = b'{"tool":"calc","args":["x"]}'
        self.assertEqual(self.go().reason, "PIN:NOT_APPROVED")  # lost approval stays lost after revert

    def test_t_pin_02_unreadable(self):
        def bad():
            raise OSError("gone")

        d = self.go(bad)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "PIN:UNREADABLE")
        self.assertFalse(self.go(lambda: "text").allowed)
        self.assertTrue(self.go().allowed)  # control

    def test_t_pin_03_admin_renewal_only(self):
        self.b.manifest = b"new"
        self.assertFalse(self.go().allowed)
        with self.assertRaises(PinRefusal):
            self.g6.approve("calc", b"new")
        self.assertFalse(self.go().allowed)
        self.g6.approve("calc", b"new", admin=True)
        self.assertTrue(self.go().allowed)

    def test_x_unknown_tool_and_no_g6(self):
        d = self.e.g5.decide(
            "p", "MSG", MSGP, "sess1", "task1", self.e.sc.envelope, "CLEAN", (), None, "other", self.b.read
        )
        self.assertEqual(d.reason, "PIN:NOT_APPROVED")
        self.e.g5.g6 = None
        d = self.e.g5.decide(
            "p", "MSG", MSGP, "sess1", "task1", self.e.sc.envelope, "CLEAN", (), None, "calc", self.b.read
        )
        self.assertEqual(d.reason, "PIN:NO_G6")


if __name__ == "__main__":
    unittest.main()
