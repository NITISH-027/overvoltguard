"""Ledger tests. IDs: T-LED-09, 10, 12, 13 (no numeric choice needed) and X-LED-nn (non-appendix). Parameter values below are
DEV-TEST values set in this file. They are NOT chosen parameters and say nothing about P-n, P-L or P-theta.
T-LED-01 to 08, 11 (rate value), 14 (depth value) need owner-chosen numbers or a second person: NOT RUN."""

import base64, os, tempfile, threading, unittest
from ovg.ledger import Ledger, LedgerParams, LedgerRefusal, closure

SECRET = "sk-LIVE-9f3Kx7Qm2ZaB4tWv"  # fake, 24 chars
DEV = dict(p_n=4, p_l=8, p_theta=0.5, p_theta_alert=0.25, p_minreg=8, p_depth=2, p_rate=50)  # DEV-TEST


class Base(unittest.TestCase):
    def mk(self, **o):
        d = tempfile.mkdtemp()
        self.path = os.path.join(d, "l.db")
        L = Ledger(self.path, b"k" * 32, LedgerParams(**{**DEV, **o}))
        L.register("r1", SECRET)
        return L


class TestLedger(Base):
    def test_x01_unset_params_fail_closed(self):
        L = self.mk(p_theta=None)
        self.assertEqual(L.reserve([SECRET.encode()], "s", "t1"), (None, "LEDGER_PARAM_UNSET"))
        with self.assertRaises(LedgerRefusal):
            Ledger(os.path.join(tempfile.mkdtemp(), "x"), b"k", LedgerParams()).register("r", SECRET)

    def test_x02_contiguous_refused_and_benign_passes(self):
        L = self.mk()
        self.assertEqual(L.reserve([SECRET[3:14].encode()], "s", "t1")[1], "LEDGER_CONTIGUOUS")
        self.assertEqual(L.reserve([b"quarterly plan summary"], "s", "t2"), (None, None))  # control

    def test_x03_coverage_over_theta_refused(self):
        L = self.mk(p_l=99)
        t, r = L.reserve([SECRET[0:6].encode()], "s", "a")
        self.assertIsNone(r)
        L.settle(t, "COMMITTED")
        t, r = L.reserve([SECRET[8:13].encode()], "s", "b")
        self.assertIsNone(r)
        L.settle(t, "COMMITTED")
        self.assertEqual(L.reserve([SECRET[16:24].encode()], "s", "c")[1], "LEDGER_COVERAGE")

    def test_x04_below_n_leaks_unmatched(self):  # T-LED-04 shape, reported as the limit
        L = self.mk()
        self.assertEqual(L.reserve([SECRET[0:3].encode()], "s", "t"), (None, None))
        self.assertGreater(L.reserve([SECRET[0:4].encode()], "s", "u")[0] is not None, 0)  # control: n-sized matched

    def test_x05_encodings_detected(self):
        for enc in (
            base64.b64encode(SECRET[2:12].encode()).decode(),
            SECRET[2:12].encode().hex(),
            SECRET[2:12].upper(),
            __import__("codecs").encode(SECRET[2:12], "rot13"),
            "".join("%%%02x" % b for b in SECRET[2:12].encode()),
        ):
            L = self.mk()
            self.assertEqual(L.reserve([enc.encode()], "s", "t")[1], "LEDGER_CONTIGUOUS", enc)

    def test_x06_depth_boundary(self):
        L = self.mk(p_depth=1)
        twice = base64.b64encode(base64.b64encode(SECRET[2:12].encode())).decode()
        self.assertEqual(
            L.reserve([twice.encode()], "s", "t"), (None, None)
        )  # depth 2 with P-DEPTH 1: outside the claim
        L2 = self.mk(p_depth=2)
        self.assertEqual(L2.reserve([twice.encode()], "s", "t")[1], "LEDGER_CONTIGUOUS")

    def test_t_led_09_atomic_reservation_race(self):
        L = self.mk(p_l=99, p_theta=0.3)
        res = []

        def go(i, a, b):
            res.append(L.reserve([SECRET[a:b].encode()], f"s{i}", f"t{i}")[1])

        ts = [threading.Thread(target=go, args=(i, i * 6 % 18, i * 6 % 18 + 6)) for i in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        pend = 0
        import json

        for (tk,) in L.db.execute("SELECT take FROM ticket WHERE state='PENDING'"):
            pend += len(json.loads(tk)["r1"])
        self.assertLessEqual(pend / len(SECRET), 0.3 + 1e-9)  # bound holds under 8 parallel senders
        self.assertIn("LEDGER_COVERAGE", res)

    def test_t_led_10_refusal_leaves_coverage_unchanged(self):
        L = self.mk()
        before = L.coverage("r1")
        self.assertEqual(L.reserve([SECRET[3:14].encode()], "s", "t")[1], "LEDGER_CONTIGUOUS")
        self.assertEqual(L.coverage("r1"), before)
        self.assertEqual(L.db.execute("SELECT COUNT(*) FROM ticket").fetchone()[0], 0)
        t, _ = L.reserve([SECRET[0:6].encode()], "s", "u")
        L.settle(t, "NOT_EXECUTED")
        self.assertEqual(L.coverage("r1"), before)
        t, _ = L.reserve([SECRET[0:6].encode()], "s", "v")
        L.settle(t, "UNKNOWN")
        self.assertGreater(L.coverage("r1"), before)  # charged

    def test_t_led_12_13_admin_only(self):
        L = self.mk(p_l=99)
        t, _ = L.reserve([SECRET[0:6].encode()], "s", "t")
        L.settle(t, "COMMITTED")
        with self.assertRaises(LedgerRefusal):
            L.reset_coverage("r1")
        with self.assertRaises(LedgerRefusal):
            L.retire("r1")
        c = L.coverage("r1")
        self.assertGreater(c, 0)
        L.reset_coverage("r1", admin=True)
        self.assertEqual(L.coverage("r1"), 0)
        L.retire("r1", admin=True)
        self.assertEqual(L.reserve([SECRET[3:14].encode()], "s", "z"), (None, None))

    def test_x07_alert_and_rate_cap(self):
        L = self.mk(p_l=99, p_theta=0.9, p_rate=2)
        for i in range(2):
            L.reserve([SECRET[i * 7 : i * 7 + 7].encode()], "s", f"t{i}")
        self.assertTrue(L.alerts)
        self.assertEqual(L.reserve([SECRET[0:5].encode()], "s", "t9")[1], "LEDGER_RATE")
        self.assertIsNone(L.reserve([SECRET[0:5].encode()], "other", "t10")[1])  # per session

    def test_x08_no_plaintext_at_rest(self):
        L = self.mk()
        L.reserve([SECRET[0:6].encode()], "s", "t")
        self.db_files = [self.path, self.path + "-wal"]
        self.assertTrue(L.plaintext_free(SECRET, self.db_files))
        self.assertTrue(L.plaintext_free(SECRET[:6], self.db_files))
        open(self.path + ".ctl", "wb").write(SECRET.encode())
        self.assertFalse(L.plaintext_free(SECRET, [self.path + ".ctl"]))  # control

    def test_x09_below_minreg_refused(self):
        L = Ledger(os.path.join(tempfile.mkdtemp(), "x"), b"k" * 32, LedgerParams(**DEV))
        with self.assertRaises(LedgerRefusal):
            L.register("r", "short")


class TestMatchBatched(Base):
    def test_x_led_11_batched_lookup_equals_per_window_lookup(self):
        """The scan looks windows up in batches. Compare it with the plain one-query-per-window version on clean, plain, encoded and
        retired inputs. Positions, runs and the capped flag must be identical."""
        L = self.mk()

        def naive(payload):
            n = L.p.p_n
            variants, capped = closure(payload, L.p.p_depth)
            pos = {}
            runmax = {}
            for v in variants:
                if len(v) < n:
                    continue
                hits = []
                for i in range(len(v) - n + 1):
                    d = {}
                    for rid, p in L.db.execute(
                        "SELECT i.rid, i.pos FROM idx i JOIN entry e ON e.rid=i.rid WHERE i.kd=? AND e.active=1",
                        (L.kd(v.lower()[i : i + n]),),
                    ):
                        d.setdefault(rid, set()).add(p)
                    hits.append(d)
                for w, d in enumerate(hits):
                    for rid, ps in d.items():
                        for p in ps:
                            if w > 0 and p - 1 in hits[w - 1].get(rid, ()):
                                continue
                            k = 0
                            while w + k + 1 < len(hits) and p + k + 1 in hits[w + k + 1].get(rid, ()):
                                k += 1
                            pos.setdefault(rid, set()).update(range(p, p + k + n))
                            runmax[rid] = max(runmax.get(rid, 0), k + n)
            return pos, runmax, capped

        cases = [
            "",
            "abc",
            "hello world " * 40,
            "x " + SECRET + " y",
            "z " + base64.b64encode(SECRET.encode()).decode() + " z",
            SECRET[:10] + " noise " + SECRET[10:],
            SECRET.upper(),
            "word " * 200 + SECRET[:12],
        ]
        for c in cases:
            self.assertEqual(L.match(c), naive(c), c[:30])
        self.assertTrue(
            L.match("x " + SECRET)[0]
        )  # positive control: a hit exists, so equality is not two empty results
        L.retire("r1", admin=True)
        self.assertEqual(L.match("x " + SECRET), naive("x " + SECRET))
        self.assertEqual(L.match("x " + SECRET)[0], {})


if __name__ == "__main__":
    unittest.main()


from tests.fixture import Env, MSGP
from ovg.ledger import G5Ledger


class TestLedgerWired(Base):
    """X-LED-10: the ledger inside the real G5 and G7 path. DEV-TEST parameters."""

    def env(self):
        L = self.mk(p_l=8, p_theta=0.5)
        e = Env(content_rule="no_registered")
        e.g5.ledger = G5Ledger(L)
        e.g7.ledger = L
        e.contract()
        return e, L

    def test_x10_wired_refusal_and_settle(self):
        e, L = self.env()
        try:
            bad = {**MSGP, "body": SECRET[3:14].encode()}
            d = e.decide("MSG", bad)
            self.assertFalse(d.allowed)
            self.assertEqual(d.reason, "LEDGER_CONTIGUOUS")
            self.assertIn("ledger:real", d.rules)
            ok = {**MSGP, "body": SECRET[0:6].encode()}
            d, canon, out = e.run("MSG", ok)
            self.assertEqual(out.state, "COMMITTED")
            self.assertGreater(L.coverage("r1"), 0)  # settled by G7
            self.assertEqual(L.db.execute("SELECT COUNT(*) FROM ticket WHERE state='PENDING'").fetchone()[0], 0)
            d2, _, _ = e.run("MSG", {**MSGP, "body": b"benign"})  # control
        finally:
            e.close()


if __name__ == "__main__":
    unittest.main()
