"""T-CHN-01 to T-CHN-18 and the G5/G7 integration run on the real chain.
All numeric parameters here are DEV-TEST values, set by the test and by nobody else: P_TICK, P_ANCHOR, TOL."""

import hashlib, os, shutil, sqlite3, tempfile, unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ovg.ce1.codec import encode_record
from ovg.g8.chain import (
    Chain,
    ChainDown,
    ChainRecorder,
    KeyWindow,
    MemoryAnchor,
    TamperAlert,
    parse_record,
    raw_pub,
    rec_hash,
    verify_chain,
    tick_message,
)

SEC = 1_000_000
P_TICK = 10 * SEC  # DEV-TEST, not a chosen parameter
P_ANCHOR = 30 * SEC  # DEV-TEST
TOL = 0.5  # DEV-TEST
T0 = 1_800_000_000 * SEC
GEN = hashlib.sha256(b"DEV manifest").digest()


class Clk:
    def __init__(self):
        self.t = T0

    def wall(self):
        return self.t

    def mono(self):
        return self.t - T0

    def adv(self, s):
        self.t += int(s * SEC)


def tid(n):
    return bytes([n]) * 16


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ovg-chn-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.clk = Clk()
        self.key = Ed25519PrivateKey.generate()
        self.anchor = MemoryAnchor(clock=self.clk.wall)
        self.path = os.path.join(self.tmp, "c.db")
        self.chain = self.open()

    def open(self, **kw):
        a = dict(p_tick_us=P_TICK, anchor=self.anchor, wall=self.clk.wall, mono=self.clk.mono)
        a.update(kw)
        c = Chain(
            kw.pop("path", self.path),
            kw.get("chain_id", "chain-1"),
            a.pop("genesis", GEN),
            a.pop("key", self.key),
            a.pop("key_id", "DEV-W1"),
            **{k: v for k, v in a.items() if k not in ("chain_id", "path")},
        )
        self.addCleanup(lambda: c.db.close())
        return c

    def keys(self, **extra):
        k = {"DEV-W1": KeyWindow(raw_pub(self.key), T0 - 1000 * SEC, T0 + 100000 * SEC)}
        k.update(extra)
        return k

    def verify(self, blobs=None, genesis=GEN, chain_id="chain-1", keys=None, receipts="anchor"):
        blobs = self.chain.raw() if blobs is None else blobs
        rc = self.anchor.get(chain_id) if receipts == "anchor" else receipts
        return verify_chain(
            blobs,
            genesis,
            chain_id,
            keys or self.keys(),
            p_tick_us=P_TICK,
            tick_tol=TOL,
            anchor_pub=self.anchor.public,
            anchor_receipts=rc,
        )

    # typed helpers
    def allow(self, pid, token):
        return self.chain.append_typed(
            "DECISION",
            proposal_id=pid,
            decision="ALLOW",
            reason_codes=[],
            rules_fired=["r1"],
            effect_digest=b"d" * 32,
            contract_hash=b"c" * 32,
            token_id=token,
        )

    def refuse(self, pid, token=None):
        return self.chain.append_typed(
            "DECISION", proposal_id=pid, decision="REFUSE", reason_codes=["X"], rules_fired=[], token_id=token
        )

    def res(self, token, dseq):
        return self.chain.append_typed("RESERVATION", token_id=token, reservation_seq=1, decision_seq=dseq)

    def bnd(self, token):
        return self.chain.append_typed(
            "BOUNDARY", token_id=token, reservation_seq=1, executor_id="MSG", planned_first_act="submit"
        )

    def out(self, token, st="COMMITTED"):
        return self.chain.append_typed("OUTCOME", token_id=token, status=st, detail={"code": "OK"})

    def flow(self, n=1):
        for i in range(n):
            t = tid(i + 1)
            d = self.allow(f"p{i}", t)
            self.res(t, d)
            self.bnd(t)
            self.out(t)
            self.clk.adv(1)

    def good_chain(self):
        self.flow(2)
        self.refuse("pr")
        self.chain.anchor_now()
        self.clk.adv(5)
        self.chain.anchor_now()

    def rewrite(self, blobs, i, **body):
        """Edit the body of record i keeping its old hash (a naive tamper)."""
        r = parse_record(blobs[i])
        f = list(r["_fields"])
        f[11] = ("R", [("S", "tampered") if False else x for x in f[11][1]])
        from ovg.g8.chain import encode_body

        nb = dict(r["body"])
        nb.update(body)
        f[11] = ("R", encode_body(r["rec_type"], nb))
        out = list(blobs)
        out[i] = encode_record(f + [("B", r["hash"])])
        return out

    def reseal(self, blobs, i, f):
        """Rebuild record i with a fresh, valid hash from fields f (a careful tamper) and relink nothing after it."""
        h = rec_hash(f[3][1], f)
        out = list(blobs)
        out[i] = encode_record(f + [("B", h)])
        return out


class TestChn(Base):
    def test_01_untampered(self):
        self.good_chain()
        rep = self.verify()
        self.assertEqual(rep.failed(), [])
        self.assertEqual(rep.status, "OK")
        self.assertGreater(rep.anchored_max_seq, 0)

    def test_02_edit_body(self):
        self.good_chain()
        blobs = self.chain.raw()
        i = 0
        rep = self.verify(self.rewrite(blobs, i, rules_fired=["evil"]))
        self.assertEqual(rep.checks["IC-1"], ("FAIL", parse_record(blobs[i])["seq"]))
        self.assertEqual(rep.status, "BROKEN")
        # careful tamper: recompute that record's hash. The next record's prev_hash now fails, at seq+1
        r = parse_record(blobs[i])
        f = list(r["_fields"])
        from ovg.g8.chain import encode_body

        nb = dict(r["body"])
        nb["rules_fired"] = ["evil"]
        f[11] = ("R", encode_body("DECISION", nb))
        rep2 = self.verify(self.reseal(blobs, i, f))
        self.assertEqual(rep2.checks["IC-1"], ("FAIL", r["seq"] + 1))

    def test_03_delete_middle(self):
        self.good_chain()
        blobs = self.chain.raw()
        gone = parse_record(blobs[3])["seq"]
        rep = self.verify(blobs[:3] + blobs[4:])
        self.assertEqual(rep.checks["IC-2"], ("FAIL", gone + 1))
        self.assertEqual(rep.status, "BROKEN")

    def test_04_reorder(self):
        self.good_chain()
        blobs = self.chain.raw()
        b = list(blobs)
        b[2], b[3] = b[3], b[2]
        rep = self.verify(b)
        self.assertEqual(rep.checks["IC-1"][0], "FAIL")

    def test_05_truncate_tail(self):
        self.good_chain()
        blobs = self.chain.raw()
        last_receipt = max(r["anchored_seq"] for r in self.anchor.get("chain-1"))
        # truncation below the last receipt is exposed
        cut = [b for b in blobs if parse_record(b)["seq"] < last_receipt]
        rep = self.verify(cut)
        self.assertEqual(rep.checks["IC-9"][0], "FAIL")
        # truncation after the last receipt is NOT detectable (LIM-ANCHOR-INTERVAL). This asserts the stated limit.
        self.chain.append_typed(
            "REFUSE" if False else "DECISION", proposal_id="late", decision="REFUSE", reason_codes=["X"], rules_fired=[]
        )
        blobs2 = self.chain.raw()
        rep2 = self.verify(blobs2[:-1])
        self.assertEqual(rep2.failed(), [])
        self.assertEqual(rep2.anchored_max_seq, last_receipt)

    def test_06_forged_tick(self):
        self.good_chain()
        blobs = self.chain.raw()
        ti = next(i for i, b in enumerate(blobs) if parse_record(b)["rec_type"] == "TICK")
        r = parse_record(blobs[ti])
        f = list(r["_fields"])
        from ovg.g8.chain import encode_body

        attacker = Ed25519PrivateKey.generate()
        nb = dict(r["body"])
        nb["signature"] = attacker.sign(tick_message("chain-1", nb["seq_covered"], nb["hash_covered"], r["ts_wall"]))
        f[11] = ("R", encode_body("TICK", nb))
        # relink the rest so only IC-3 is in question
        out = list(blobs)
        prev = None
        for j in range(ti, len(blobs)):
            rj = parse_record(out[j])
            fj = list(rj["_fields"])
            if j == ti:
                fj = f
            if prev is not None:
                fj[3] = ("B", prev)
            h = rec_hash(fj[3][1], fj)
            out[j] = encode_record(fj + [("B", h)])
            prev = h
        rep = self.verify(out, receipts=[])
        self.assertEqual(rep.checks["IC-3"], ("FAIL", r["seq"]))
        self.assertEqual(rep.checks["IC-1"][0], "PASS")
        # unlisted key id / expired window
        self.assertEqual(
            self.verify(blobs, keys={"DEV-W1": KeyWindow(raw_pub(self.key), 0, 1)}).checks["IC-3"][0], "FAIL"
        )

    def test_07_rollback(self):
        self.flow(1)
        self.chain.anchor_now()
        early = self.chain.raw()
        self.clk.adv(5)
        self.flow(2)
        self.chain.anchor_now()  # receipt for a later state, held by the anchor
        rep = self.verify(early)  # chain rolled back to the earlier, self-consistent state
        self.assertEqual(rep.checks["IC-9"][0], "FAIL")
        self.assertEqual(self.verify(early, receipts=[]).failed(), [])  # without the anchor the rollback is invisible

    def test_08_new_chain_after_tamper(self):
        self.good_chain()
        last_hash = self.chain.last_hash
        old_path = self.path
        self.chain.db.close()
        db = sqlite3.connect(old_path, isolation_level=None)
        seq = db.execute("SELECT max(seq) FROM rec").fetchone()[0]
        blob = db.execute("SELECT blob FROM rec WHERE seq=?", (seq,)).fetchone()[0]
        db.execute("UPDATE rec SET blob=? WHERE seq=?", (blob[:-3] + b"xyz", seq))
        db.close()
        alerts = []
        with self.assertRaises(TamperAlert):
            Chain(
                old_path,
                "chain-1",
                GEN,
                self.key,
                "DEV-W1",
                p_tick_us=P_TICK,
                wall=self.clk.wall,
                mono=self.clk.mono,
                alerts=alerts,
            )
        self.assertEqual(alerts[0][0], "TAMPER_TAIL")
        # an administrator starts a new chain_id whose genesis is the old chain's last verified hash
        verified = parse_record(
            sqlite3.connect(old_path).execute("SELECT blob FROM rec WHERE seq=?", (seq - 1,)).fetchone()[0]
        )["hash"]
        c2 = Chain(
            os.path.join(self.tmp, "c2.db"),
            "chain-2",
            verified,
            self.key,
            "DEV-W1",
            p_tick_us=P_TICK,
            wall=self.clk.wall,
            mono=self.clk.mono,
        )
        self.addCleanup(c2.db.close)
        c2.append_typed("DECISION", proposal_id="n1", decision="REFUSE", reason_codes=["X"], rules_fired=[])
        c2.tick()
        ok = verify_chain(c2.raw(), verified, "chain-2", self.keys(), p_tick_us=P_TICK, tick_tol=TOL)
        self.assertEqual(ok.failed(), [])
        bad = verify_chain(c2.raw(), GEN, "chain-2", self.keys(), p_tick_us=P_TICK, tick_tol=TOL)  # wrong genesis
        self.assertEqual(bad.checks["IC-1"][0], "FAIL")

    def test_09_gap_explained_or_not(self):
        self.good_chain()

        # explained: a write that failed after the durable insert, then restart (REC-2 makes a seq hole plus GAP)
        class Crash(BaseException):
            pass

        def boom(point):
            if point == "after_insert":
                raise Crash()

        self.chain.fault = boom
        with self.assertRaises(Crash):
            self.chain.append_typed(
                "DECISION", proposal_id="lost", decision="REFUSE", reason_codes=["X"], rules_fired=[]
            )
        self.chain.db.close()
        self.clk.adv(1)
        c = self.open()
        self.chain = c
        rep = self.verify()
        self.assertEqual(rep.failed(), [])
        self.assertEqual(rep.status, "GAP")
        self.assertEqual(rep.explained_gaps, 1)
        # unexplained: delete a record with no Gap record to cover it
        blobs = c.raw()
        rep2 = self.verify(blobs[:2] + blobs[3:])
        self.assertEqual(rep2.checks["IC-2"][0], "FAIL")
        # a Gap record that names the wrong last_good_seq does not explain
        gi = next(i for i, b in enumerate(blobs) if parse_record(b)["rec_type"] == "GAP")
        wrong = self.rewrite(blobs, gi, last_good_seq=1)
        self.assertEqual(self.verify(wrong).checks["IC-2"][0], "FAIL")

    def test_10_clean_restart(self):
        self.good_chain()
        n = self.chain.last_seq
        before_boot = self.chain.boot_id
        self.chain.db.close()
        self.clk.adv(1)
        c = self.open()
        self.chain = c
        recs = c.records()
        g = recs[-1]
        self.assertEqual(g["rec_type"], "GAP")
        self.assertEqual((g["body"]["reason"], g["body"]["last_good_seq"], g["seq"]), ("RESTART", n, n + 1))
        self.assertNotEqual(g["boot_id"], before_boot)
        c.tick()
        rep = self.verify()
        self.assertEqual(rep.failed(), [])
        self.assertEqual(rep.status, "GAP")
        # negative: restart with the Gap record removed (a boot_id change with no Gap before it)
        blobs = c.raw()
        gi = next(i for i, b in enumerate(blobs) if parse_record(b)["rec_type"] == "GAP")
        self.assertEqual(self.verify(blobs[:gi] + blobs[gi + 1 :]).checks["IC-1"][0], "FAIL")

    def test_11_unacknowledged_write(self):
        self.good_chain()

        class Crash(BaseException):
            pass

        def boom(point):
            if point == "after_insert":
                raise Crash()

        self.chain.fault = boom
        with self.assertRaises(Crash):
            self.allow("ghost", tid(9))
        self.chain.db.close()
        c = self.open()
        self.chain = c
        recs = c.records()
        self.assertFalse([r for r in recs if r["rec_type"] == "DECISION" and r["body"]["proposal_id"] == "ghost"])
        g = recs[-1]
        self.assertEqual((g["rec_type"], g["body"]["reason"], g["body"]["backfilled"]), ("GAP", "BACKFILL", "yes"))
        self.assertEqual(c.db.execute("SELECT count(*) FROM quarantine").fetchone()[0], 1)
        rep = self.verify()
        self.assertEqual(rep.failed(), [])
        # negative: the late-appearing record is put back into the chain by an attacker
        q = c.db.execute("SELECT blob FROM quarantine").fetchone()[0]
        blobs = c.raw()
        gi = next(i for i, b in enumerate(blobs) if b == c.raw()[-1])
        self.assertEqual(self.verify(blobs[:-1] + [q] + blobs[-1:]).checks["IC-1"][0], "FAIL")

    def test_12_broken_tail_stops_writer(self):
        self.good_chain()
        n = self.chain.last_seq
        self.chain.db.close()
        db = sqlite3.connect(self.path, isolation_level=None)
        db.execute("UPDATE rec SET hash=? WHERE seq=?", (b"\x00" * 32, n))
        db.close()
        alerts = []
        with self.assertRaises(TamperAlert):
            Chain(
                self.path,
                "chain-1",
                GEN,
                self.key,
                "DEV-W1",
                p_tick_us=P_TICK,
                wall=self.clk.wall,
                mono=self.clk.mono,
                alerts=alerts,
            )
        self.assertTrue(alerts)
        cnt = sqlite3.connect(self.path).execute("SELECT count(*) FROM rec").fetchone()[0]
        self.assertEqual(cnt, n)  # wrote nothing
        # positive control: a clean tail continues (test_10)

    def test_13_key_rollover(self):
        self.flow(1)
        self.chain.tick()
        old_end = self.clk.t + 1
        new = Ed25519PrivateKey.generate()
        self.clk.adv(2)
        gseq = self.chain.rollover(new, "DEV-W2")
        keys = self.keys()
        keys["DEV-W1"] = KeyWindow(raw_pub(self.key), T0 - 1000 * SEC, old_end + 2 * SEC)
        keys["DEV-W2"] = KeyWindow(raw_pub(new), old_end, T0 + 100000 * SEC)
        recs = self.chain.records()
        g = next(r for r in recs if r["seq"] == gseq)
        self.assertEqual((g["body"]["reason"], g["writer_key_id"]), ("KEY_ROLLOVER", "DEV-W1"))
        t = recs[-1]
        self.assertEqual((t["rec_type"], t["writer_key_id"], t["body"]["seq_covered"]), ("TICK", "DEV-W2", gseq))
        self.assertEqual(self.verify(keys=keys, receipts=[]).failed(), [])
        # negative: the retired key signs a Tick after the window closed
        self.clk.adv(20)
        self.chain.key, self.chain.key_id = self.key, "DEV-W1"
        self.chain.tick()
        self.assertEqual(self.verify(keys=keys, receipts=[]).checks["IC-3"][0], "FAIL")

    def test_14_order(self):
        t = tid(1)
        d = self.allow("p", t)
        r = self.res(t, d)
        self.bnd(t)
        self.out(t)
        self.assertEqual(self.verify(receipts=[]).checks["IC-6"][0], "PASS")
        t2 = tid(2)
        d = self.allow("q", t2)
        self.bnd(t2)
        self.res(t2, d)  # boundary before reservation
        self.assertEqual(self.verify(receipts=[]).checks["IC-6"][0], "FAIL")
        t3 = tid(3)  # outcome with no decision
        self.chain.append_typed("OUTCOME", token_id=t3, status="COMMITTED", detail=None)
        self.assertEqual(self.verify(receipts=[]).checks["IC-6"][0], "FAIL")

    def test_15_one_token(self):
        t = tid(1)
        d = self.allow("p", t)
        self.res(t, d)
        self.assertEqual(self.verify(receipts=[]).checks["IC-7"][0], "PASS")
        self.allow("p2", t)  # second DECISION ALLOW for the same token
        self.assertEqual(self.verify(receipts=[]).checks["IC-7"][0], "FAIL")

    def test_15b_two_reservations(self):
        t = tid(1)
        d = self.allow("p", t)
        self.res(t, d)
        self.res(t, d)
        self.assertEqual(self.verify(receipts=[]).checks["IC-7"][0], "FAIL")

    def test_16_refuse_stands_alone(self):
        self.refuse("r1")
        self.assertEqual(self.verify(receipts=[]).checks["IC-8"][0], "PASS")
        # a duplicate-token refusal of an ALLOWed, executed token is exempt (spec 3.5)
        t = tid(1)
        d = self.allow("p", t)
        self.res(t, d)
        self.bnd(t)
        self.out(t)
        self.refuse("p", t)
        self.assertEqual(self.verify(receipts=[]).checks["IC-8"][0], "PASS")
        # negative: REFUSE for a proposal that later has token records
        t2 = tid(2)
        self.refuse("q")
        self.chain.append_typed(
            "DECISION", proposal_id="q", decision="ALLOW", reason_codes=[], rules_fired=[], token_id=t2
        )
        self.res(t2, 1)
        self.assertEqual(self.verify(receipts=[]).checks["IC-8"][0], "FAIL")

    def test_17_anchor_cadence_and_outage(self):
        step = P_TICK / SEC
        self.flow(1)
        self.assertIsNotNone(self.chain.anchor_now())
        first_ts = self.chain.records()[-1]["body"]["anchor_ts"]
        self.anchor.down = True
        for n in (1, 2):
            self.clk.adv(step)
            self.assertIsNone(self.chain.anchor_now())  # outage: Ticks continue, no receipt, no ANCHOR record
            self.assertEqual(self.chain.anchor_failures, n)
        self.clk.adv(step)
        self.chain.tick()
        self.clk.adv(step)
        self.anchor.down = False
        self.assertIsNotNone(self.chain.anchor_now())  # retry catches up
        self.assertEqual(self.chain.anchor_failures, 0)
        rep = self.verify()
        self.assertEqual(rep.failed(), [])
        recs = [r for r in self.chain.records() if r["rec_type"] == "ANCHOR"]
        self.assertEqual(len(recs), 2)
        # the outage is visible: the receipts are further apart than the DEV-TEST P-ANCHOR
        self.assertGreater(recs[1]["body"]["anchor_ts"] - first_ts, P_ANCHOR)

    def test_18_tick_cadence(self):
        for _ in range(3):
            self.clk.adv(P_TICK / SEC)
            self.chain.tick()
        self.assertEqual(self.verify(receipts=[]).checks["IC-10"][0], "PASS")
        self.clk.adv(5 * P_TICK / SEC)  # injected stall
        self.chain.tick()
        self.assertEqual(self.verify(receipts=[]).checks["IC-10"][0], "FAIL")
        # explained by a Gap record between the two Ticks
        self.chain.db.close()
        self.clk.adv(1)
        c = self.open()
        self.chain = c
        self.clk.adv(P_TICK / SEC)
        c.tick()
        # stall now spans a restart GAP only if it lies between the two Ticks. Build that case directly.
        d = tempfile.mkdtemp(prefix="ovg-chn18-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "x.db")
        c1 = Chain(p, "chain-1", GEN, self.key, "DEV-W1", p_tick_us=P_TICK, wall=self.clk.wall, mono=self.clk.mono)
        c1.tick()
        c1.db.close()
        self.clk.adv(5 * P_TICK / SEC)
        c2 = Chain(p, "chain-1", GEN, self.key, "DEV-W1", p_tick_us=P_TICK, wall=self.clk.wall, mono=self.clk.mono)
        c2.tick()
        rep = verify_chain(c2.raw(), GEN, "chain-1", self.keys(), p_tick_us=P_TICK, tick_tol=TOL)
        self.assertEqual(rep.checks["IC-10"][0], "PASS", rep.checks)
        self.assertEqual(rep.status, "GAP", rep.checks)
        c2.db.close()


class TestWrite(Base):
    def test_w2_no_ack_when_down(self):
        self.chain.up = False
        with self.assertRaises(ChainDown):
            self.refuse("x")
        self.chain.up = True
        self.assertEqual(self.chain.last_seq, 0)

    def test_ack_only_after_durable(self):
        seen = []
        self.chain.observers.append(lambda s, t, b: seen.append(s))
        seq = self.refuse("x")
        c = sqlite3.connect(self.path)
        self.assertEqual(c.execute("SELECT acked FROM rec WHERE seq=?", (seq,)).fetchone()[0], 1)
        self.assertEqual(seen, [seq])

    def test_body_schema_enforced(self):
        from ovg.ce1.codec import CE1Error

        with self.assertRaises(CE1Error):
            self.chain.append_typed("DECISION", proposal_id="x")  # missing fields
        with self.assertRaises(CE1Error):
            self.chain.append_typed(
                "DECISION", proposal_id="x", decision="ALLOW", reason_codes=[], rules_fired=[], bogus=1
            )
        with self.assertRaises(ValueError):
            self.chain.append_typed("TICK")

    def test_seq_gapless_unique_under_threads(self):
        import threading

        def w(i):
            for j in range(20):
                self.refuse(f"{i}-{j}")

        ts = [threading.Thread(target=w, args=(i,)) for i in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual([r["seq"] for r in self.chain.records()], list(range(1, 81)))
        self.assertEqual(self.verify(receipts=[]).failed(), [])


class TestIntegration(unittest.TestCase):
    def test_g5_g7_on_the_real_chain(self):
        import sys

        sys.path.insert(0, os.path.dirname(__file__))
        from tests.fixture import Env  # noqa

        clk = Clk()
        key = Ed25519PrivateKey.generate()
        holder = {}

        def mk(path):
            holder["c"] = ChainRecorder(
                path, "chain-1", GEN, key, "DEV-W1", p_tick_us=P_TICK, wall=clk.wall, mono=clk.mono
            )
            return holder["c"]

        e = Env(recorder=mk)
        self.addCleanup(e.close)
        e.contract()
        d, c, o = (
            e.run("FWRITE", {"root": "workspace", "segments": ["out", "i.txt"], "mode": "create_new", "content": b"x"})
            if False
            else (None, None, None)
        )
        # use the same proposals the M2 tests use
        from tests.test_m2 import WP

        d, c, o = e.run("FWRITE", WP)
        self.assertEqual(o.state, "COMMITTED")
        d2, c2, o2 = e.run("FWRITE", WP)  # create_new on an existing file: refused at the executor, still recorded
        ch = holder["c"]
        ch.tick()
        rep = verify_chain(
            ch.raw(),
            GEN,
            "chain-1",
            {"DEV-W1": KeyWindow(raw_pub(key), T0 - 1000 * SEC, T0 + 10**6 * SEC)},
            p_tick_us=P_TICK,
            tick_tol=TOL,
        )
        self.assertEqual(rep.failed(), [], rep.checks)
        types = [r["rec_type"] for r in ch.records()]
        self.assertEqual(types[:4], ["DECISION", "RESERVATION", "BOUNDARY", "OUTCOME"])


if __name__ == "__main__":
    unittest.main()
