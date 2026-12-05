"""X-WIN-01: non-appendix ID. On a platform without Linux inotify the E2 resource witness raises a clear OSError (ENOSYS) instead of a ctypes TypeError.
Simulated here by patching sys.platform on Linux, so this is NOT a run on native Windows (see the register, X-WIN-02). Tier H."""

import errno
import sys
import unittest
from unittest import mock

from ovg.evidence import source


class WinSafe(unittest.TestCase):
    def test_x_win_01_clear_error_without_inotify(self):
        for plat in ("win32", "darwin"):
            with mock.patch.object(sys, "platform", plat):
                self.assertFalse(source.inotify_available())
                with self.assertRaises(OSError) as c:
                    source.ResourceWitness(None, set(), set(), lambda b: b)
                self.assertEqual(c.exception.errno, errno.ENOSYS)

    def test_x_win_01b_linux_unchanged(self):
        with mock.patch.object(sys, "platform", "linux"):
            self.assertTrue(source.inotify_available())


if __name__ == "__main__":
    unittest.main()
