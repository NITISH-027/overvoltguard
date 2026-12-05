"""T-DIR-02 (subdomain and embedded part), 04, 06, 07, 08, 09 as far as the mechanism goes, and X-DIR extras. T-DIR-01, 03, 05, 10
are NOT RUN (P-LOOK-D unset, confusables mapping not chosen, P-STALE unset, no second person)."""

import os, tempfile, unittest
from ovg.g4 import Directory, DirRefusal, lookalike_flags

SEQ = {
    "proposal": True,
    "notice": True,
    "second_device_confirmation": True,
    "delay_elapsed": True,
}  # a test fixture, not an admin path


class TestDir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, "dir.db")
        self.D = Directory(self.path, b"k" * 32)
        self.D.add_candidate("p1", "alice@example.com")
        self.D.promote("p1", SEQ)

    def test_t_dir_02_subdomain_and_embedded(self):
        self.assertEqual(lookalike_flags("example.com", ["example.com"]), [])  # exact domain unflagged
        for bad in ("example.com.evil.net", "mail.example.com", "example-support.net", "notexample.com"):
            self.assertTrue(lookalike_flags(bad, ["example.com"]), bad)  # flag set, never silently allowed
        self.assertEqual(lookalike_flags("unrelated.org", ["example.com"]), [])
        r = self.D.add_candidate("p2", "x@example.com.evil.net")
        self.assertTrue(r["flags"])  # recorded on the candidate
        self.assertFalse(self.D.resolve("x@example.com.evil.net")["usable"])

    def test_t_dir_04_candidate_never_resolves(self):
        self.D.add_candidate("p3", "bob@example.org")
        self.assertEqual(self.D.resolve("bob@example.org"), {"usable": False, "reason": "CANDIDATE", "pid": "p3"})
        self.assertTrue(self.D.resolve("alice@example.com")["usable"])  # control: ACTIVE resolves
        with self.assertRaises(DirRefusal):
            self.D.promote("p3", None)  # agent-proposed stays CANDIDATE
        self.assertEqual(self.D.status("p3"), "CANDIDATE")

    def test_t_dir_06_raw_address_only(self):
        for bad in (
            "Alice <alice@example.com>",
            "alice",
            "the boss",
            "a@b@c.com",
            "a b@example.com",
            "alice@example.com.",
        ):
            with self.assertRaises(DirRefusal, msg=bad):
                self.D.resolve(bad)
            with self.assertRaises(DirRefusal, msg=bad):
                self.D.add_candidate("px", bad)
        self.assertTrue(self.D.resolve("alice@Example.COM")["usable"])  # domain case is canonicalised by G3b
        self.assertEqual(
            self.D.resolve("Alice@example.com")["reason"], "UNKNOWN"
        )  # local part is case-sensitive (G3b rule), no fuzzy match

    def test_t_dir_07_direction(self):
        self.assertEqual(self.D.demote("p1"), "CANDIDATE")  # tightening applies at once
        self.assertFalse(self.D.resolve("alice@example.com")["usable"])
        for partial in (
            {},
            {"proposal": True},
            {**SEQ, "delay_elapsed": False},
            {**SEQ, "second_device_confirmation": False},
        ):
            with self.assertRaises(DirRefusal):
                self.D.promote("p1", partial)  # any step skipped: refused
        self.assertEqual(self.D.status("p1"), "CANDIDATE")

    def test_t_dir_08_retired(self):
        self.D.retire("p1", SEQ)
        self.assertEqual(self.D.status("p1"), "RETIRED")  # kept in the record
        self.assertEqual(self.D.resolve("alice@example.com")["reason"], "RETIRED")  # not usable in a new contract
        with self.assertRaises(DirRefusal):
            self.D.promote("p1", SEQ)
        with self.assertRaises(DirRefusal):
            self.D.retire("p1", None)

    def test_t_dir_09_no_plaintext_local_part_at_rest(self):
        self.D.add_candidate("p9", "uniquelocalpart77@example.net")
        raw = b"".join(open(os.path.join(self.d, f), "rb").read() for f in os.listdir(self.d))
        self.assertNotIn(b"uniquelocalpart77", raw)
        self.assertNotIn(b"alice", raw)
        self.assertTrue(self.D.resolve("alice@example.com")["usable"])  # matching works via the digest
        open(os.path.join(self.d, "ctl.txt"), "w").write("uniquelocalpart77")  # control: the search can find plaintext
        raw = b"".join(open(os.path.join(self.d, f), "rb").read() for f in os.listdir(self.d))
        self.assertIn(b"uniquelocalpart77", raw)

    def test_x_dir_10_staleness_not_evaluated_when_unset(self):
        r = self.D.resolve("alice@example.com")
        self.assertFalse(r["staleness_checked"])  # the gap is stated, not hidden
        D2 = Directory(
            os.path.join(self.d, "d2.db"), b"k" * 32, p_stale=10, now=lambda: 100
        )  # DEV-TEST value, mechanism only
        D2.add_candidate("q", "a@example.com")
        D2.promote("q", SEQ)
        D2.db.execute("UPDATE entry SET confirmed_at=0")
        self.assertEqual(D2.resolve("a@example.com")["reason"], "STALE_TREATED_AS_CANDIDATE")


if __name__ == "__main__":
    unittest.main()
