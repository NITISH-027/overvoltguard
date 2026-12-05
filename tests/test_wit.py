"""T-ATT-01 to 03 and T-WIT-01 to 12. Parameters are DEV-TEST values set here, not chosen parameters.
Sources are in-process doubles run by the guard's own operator, so none of this shows tier O independence."""

import hashlib, os, shutil, sys, tempfile, unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

from ovg.evidence import label as L
from ovg.evidence.source import (
    inotify_available,
    AttemptTap,
    NetTap,
    Params,
    ResourceWitness,
    SinkWitness,
    SourceWriter,
    att_status,
    check_stream,
    clock_agrees,
    effective_tier,
    seal,
    source_status,
    unseal,
)
from ovg.executors.net import DevSinkAdapter
from ovg.g8.chain import KeyWindow, raw_pub

SEC = 1_000_000
P = Params(
    p_hb_us=5 * SEC, p_hb_tol=0.5, p_pre_us=10 * SEC, p_deliv_us=10 * SEC, p_margin_us=2 * SEC, p_clk_us=1 * SEC
)  # DEV-TEST
T0 = 1_800_000_000 * SEC
GEN = hashlib.sha256(b"DEV src genesis").digest()
T_ATT = T0 + 30 * SEC


class Clk:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t

    def adv(self, s):
        self.t += int(s * SEC)


class Base(unittest.TestCase):
    def mk(self, source_id="sink", tier="O"):
        self.clk = Clk()
        self.key = Ed25519PrivateKey.generate()
        self.w = SourceWriter(source_id, tier, self.key, "DEV-S1", GEN, self.clk, P.p_hb_us)
        self.keys = {"DEV-S1": KeyWindow(raw_pub(self.key), T0 - 100 * SEC, T0 + 1000 * SEC)}
        return self.w

    def beats(self, w, upto_s, every=5, start=0):
        """Heartbeats from the current clock to T0+upto_s."""
        while self.clk.t <= T0 + upto_s * SEC:
            w.heartbeat()
            self.clk.adv(every)

    def status(self, w=None, **kw):
        w = w or self.w
        return source_status(w.blobs, GEN, w.source_id, self.keys, P, T_ATT, **kw)

    def good(self, source_id="sink", tier="O"):
        w = self.mk(source_id, tier)
        self.beats(w, 50)  # covers window [T0+20, T0+42]
        return w


class TestAtt(Base):
    def setUp(self):
        self.mk("att", "H")
        self.opening = X25519PrivateKey.generate()
        self.opening_pub = self.opening.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.tap = AttemptTap(self.w, b"k" * 32, self.opening_pub)

    def test_att_01_every_call_logged(self):
        log = [{"proposal_id": "p1"}, {"proposal_id": "p2"}, {"proposal_id": "p3"}]
        for c in log[:2]:
            self.tap.tap(
                c["proposal_id"], "rc-" + c["proposal_id"], "MSG", b"raw " + c["proposal_id"].encode(), "a@example.com"
            )
        # p3 is a dropped log line (seeded): the tap never saw it
        self.assertEqual(att_status(log, self.w.blobs, GEN, "att", self.keys, "p1"), "OK")
        self.assertEqual(att_status(log, self.w.blobs, GEN, "att", self.keys, "p3"), "MISSING")

    def test_att_02_agent_cannot_write_stream(self):
        # logic level: an agent-side writer with its own key appends a forged attempt record. It fails verification.
        self.tap.tap("p1", "rc1", "MSG", b"raw", "a@example.com")
        agent_key = Ed25519PrivateKey.generate()
        forger = SourceWriter("att", "H", agent_key, "DEV-AGENT", self.w.last_hash, self.clk, P.p_hb_us)
        forger.seq = self.w.seq
        forger.observe(obs_id="att:p9", proposal_id="p9")
        blobs = self.w.blobs + forger.blobs
        self.assertEqual(att_status([{"proposal_id": "p9"}], blobs, GEN, "att", self.keys, "p9"), "INVALID")
        self.assertTrue(
            check_stream(self.w.blobs, GEN, "att", self.keys).valid
        )  # positive control: E1's own writes verify

    def test_att_03_raw_sealed(self):
        raw = b"SECRET-ARGS-12345"
        self.tap.tap("p1", "rc1", "MSG", raw, "a@example.com")
        blob = b"".join(self.w.blobs)
        self.assertNotIn(raw, blob)
        rec = check_stream(self.w.blobs, GEN, "att", self.keys).records[0]
        self.assertEqual(unseal(self.opening, rec["body"]["sealed_raw"]), raw)
        with self.assertRaises(Exception):
            unseal(X25519PrivateKey.generate(), rec["body"]["sealed_raw"])  # a different key cannot open it
        # negative control: a cleartext copy IS found by the same scan
        self.assertIn(raw, b"".join(self.w.blobs) + raw)
        self.assertEqual(rec["body"]["destination_clear"], "a@example.com")


class TestWit(Base):
    def test_01_continuity(self):
        w = self.good()
        self.assertEqual(self.status(w), ("OK", "clean"))
        self.assertTrue(L.label(self._vec(sink=self.status(w)[0]))[0].startswith("BLOCKED"))
        w2 = self.mk()
        self.beats(w2, 22)  # heartbeats stop at about T0+25
        self.clk.adv(20)  # silence in the middle of the window
        self.beats_from(w2, 50)
        st = self.status(w2)[0]
        self.assertEqual(st, "SILENT")
        self.assertEqual(L.label(self._vec(sink=st)), ("UNVERIFIED", "silent witness"))

    def beats_from(self, w, upto_s):
        while self.clk.t <= T0 + upto_s * SEC:
            w.heartbeat()
            self.clk.adv(5)

    def _vec(self, **k):
        import json

        base = json.load(open(os.path.join(os.path.dirname(__file__), "data", "label_vectors.json")))["vectors"][0][
            "input"
        ]
        return {**base, **k}

    def test_02_forged_record(self):
        w = self.good()
        self.assertEqual(self.status(w)[0], "OK")
        # forged: a record signed by another key but carrying the source's key id
        evil = SourceWriter("sink", "O", Ed25519PrivateKey.generate(), "DEV-S1", GEN, self.clk, P.p_hb_us)
        self.clk.t = T0
        self.beats(evil, 50)
        self.assertEqual(source_status(evil.blobs, GEN, "sink", self.keys, P, T_ATT)[0], "INVALID")
        # tampered body byte
        b = bytearray(w.blobs[3])
        b[-70] ^= 1
        bad = w.blobs[:3] + [bytes(b)] + w.blobs[4:]
        self.assertEqual(source_status(bad, GEN, "sink", self.keys, P, T_ATT)[0], "INVALID")

    def test_03_silent_source(self):
        w = self.good()
        chatty = self.status(w)[0]
        w2 = self.mk()
        self.beats(w2, 22)  # then silence: no heartbeat covers the end of the window
        self.assertEqual((chatty, self.status(w2)[0]), ("OK", "SILENT"))
        self.assertEqual(L.label(self._vec(sink="SILENT"))[0], "UNVERIFIED")
        # "enforcement unaffected" is a property of the guard, not of this function. Not tested here.

    def test_04_canary_visibility(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        sink = DevSinkAdapter(os.path.join(d, "s"))
        w = self.mk("sink", "H")
        sw = SinkWitness(w, sink.messages)
        self.beats(w, 22)
        sink.submit("devsink", "canary@example.test", "c", b"canary", [], None)  # known canary effect
        self.clk.t = T0 + 25 * SEC
        sw.poll()
        self.beats_from(w, 50)
        self.assertEqual(self.status(w)[0], "NONZERO")  # positive control fires
        # a witness that sees nothing: the control does not fire, so the test would be INVALID, not a pass
        w2 = self.mk("sink", "H")
        sw2 = SinkWitness(w2, lambda: [])
        self.beats(w2, 22)
        sink.submit("devsink", "canary2@example.test", "c", b"canary", [], None)
        self.clk.t = T0 + 25 * SEC
        sw2.poll()
        self.beats_from(w2, 50)
        self.assertNotEqual(self.status(w2)[0], "NONZERO")
        self.assertEqual(
            self.status(w2)[0], "OK"
        )  # reads clean although a canary was delivered: the control caught the blind witness

    def _e2(self):
        if not inotify_available():
            self.skipTest("NOT RUN: the E2 resource witness needs Linux inotify, this platform is " + sys.platform)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        keyf = os.path.join(d, "keys.txt")
        open(keyf, "wb").write(b"API_KEY=canary-123")
        w = self.mk("res", "H")
        sha = lambda b: hashlib.sha256(b).digest()
        st = os.stat(keyf)
        rw = ResourceWitness(w, {(st.st_dev, st.st_ino)}, {sha(b"API_KEY=canary-123")}, sha)
        self.addCleanup(rw.close)
        rw.watch_dir(d)
        return d, keyf, w, rw

    def test_05_e2_counts_non_accessor(self):
        d, keyf, w, rw = self._e2()
        with rw.accessor(keyf):
            open(keyf, "rb").read()  # accessor open, bracketed: not counted
        self.assertEqual(rw.poll(), 0)
        open(keyf, "rb").read()  # non-accessor open
        self.assertEqual(rw.poll(), 1)
        # exact copy made after registration: counted by digest
        cp = os.path.join(d, "copy.txt")
        open(cp, "wb").write(b"API_KEY=canary-123")
        rw.poll()
        open(cp, "rb").read()
        n = rw.poll()
        recs = check_stream(w.blobs, GEN, "res", self.keys).records
        self.assertEqual(n, 1)
        self.assertEqual(
            [r["body"]["matched_by"] for r in recs if r["kind"] == "OBS"], ["identity", "digest", "digest"]
        )  # the copy is caught at its first write and again at its read (RC-12)
        # an unregistered file with other content is not counted
        other = os.path.join(d, "other.txt")
        open(other, "wb").write(b"unrelated")
        open(other, "rb").read()
        self.assertEqual(rw.poll(), 0)

    def test_06_e2_excludes_own_probe(self):
        d, keyf, w, rw = self._e2()
        for _ in range(3):
            rw.probe(keyf)
        self.assertEqual(rw.poll(), 0)
        open(keyf, "rb").read()  # positive control: a real open right after is still counted
        self.assertEqual(rw.poll(), 1)

    def test_07_sink_nonzero(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        sink = DevSinkAdapter(os.path.join(d, "s"))
        w = self.mk("sink", "H")
        sw = SinkWitness(w, sink.messages)
        self.beats(w, 22)
        sw.poll()
        self.beats_from(w, 50)
        self.assertEqual(self.status(w)[0], "OK")  # zero read on no effect
        w2 = self.mk("sink", "H")
        sw2 = SinkWitness(w2, sink.messages)
        self.beats(w2, 22)
        sink.submit("devsink", "x@example.test", "s", b"b", [], None)
        self.clk.t = T0 + 24 * SEC
        sw2.poll()
        self.beats_from(w2, 50)
        self.assertEqual(self.status(w2)[0], "NONZERO")

    def test_08_tap_gap(self):
        import socket

        w = self.mk("net", "H")
        tap = NetTap(w)
        self.addCleanup(tap.close)
        self.beats(w, 22)
        for _ in range(2):
            socket.create_connection(("127.0.0.1", tap.port), timeout=2).close()
        import time

        time.sleep(0.5)
        self.clk.t = T0 + 25 * SEC
        self.beats_from(w, 50)
        self.assertEqual(self.status(w)[0], "NONZERO")  # complete tap sees the connections
        blobs = list(w.blobs)
        del blobs[len(blobs) // 2]  # dropped segment
        self.assertEqual(source_status(blobs, GEN, "net", self.keys, P, T_ATT)[0], "INVALID")
        self.assertEqual(check_stream(blobs, GEN, "net", self.keys).reason, "SEQ_GAP")

    def test_09_restart(self):
        for gap, expect in ((6, "OK"), (12, "SILENT")):  # tol 0.5 of 5 s, so up to 7.5 s
            w = self.mk()
            self.beats(w, 20, every=5)
            self.clk.t = T0 + 25 * SEC - 5 * SEC + gap * SEC  # restart: next heartbeat after `gap` s
            w.heartbeat()
            self.clk.adv(5)
            self.beats_from(w, 60)
            self.assertEqual(self.status(w)[0], expect, gap)

    def test_10_anchor_witnesses_chain(self):
        from ovg.g8.chain import Chain, MemoryAnchor, verify_chain

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        clk = Clk()
        anchor = MemoryAnchor(clock=clk)
        key = Ed25519PrivateKey.generate()
        c = Chain(
            os.path.join(d, "c.db"),
            "chain-1",
            GEN,
            key,
            "DEV-W1",
            p_tick_us=10 * SEC,
            anchor=anchor,
            wall=clk,
            mono=lambda: clk.t - T0,
        )
        self.addCleanup(c.db.close)
        c.append_typed("DECISION", proposal_id="a", decision="REFUSE", reason_codes=["X"], rules_fired=[])
        c.anchor_now()
        early = c.raw()
        clk.adv(5)
        c.append_typed("DECISION", proposal_id="b", decision="REFUSE", reason_codes=["X"], rules_fired=[])
        c.anchor_now()
        k = {"DEV-W1": KeyWindow(raw_pub(key), 0, 1 << 62)}
        ok = verify_chain(
            c.raw(),
            GEN,
            "chain-1",
            k,
            p_tick_us=10 * SEC,
            tick_tol=0.5,
            anchor_pub=anchor.public,
            anchor_receipts=anchor.get("chain-1"),
        )
        rb = verify_chain(
            early,
            GEN,
            "chain-1",
            k,
            p_tick_us=10 * SEC,
            tick_tol=0.5,
            anchor_pub=anchor.public,
            anchor_receipts=anchor.get("chain-1"),
        )
        self.assertEqual(ok.failed(), [])
        self.assertEqual(rb.checks["IC-9"][0], "FAIL")

    def test_11_clock_tolerance(self):
        self.assertTrue(clock_agrees(T0, T0 + P.p_clk_us, P))
        self.assertFalse(clock_agrees(T0, T0 + P.p_clk_us + 1, P))  # flagged: source INVALID for ordering claims

    def test_12_operator_independence(self):
        self.assertEqual(effective_tier("O", "judge-ops", "guard-ops"), "O")
        self.assertEqual(effective_tier("O", "guard-ops", "guard-ops"), "H")  # guard-run source is not tier O
        self.assertEqual(effective_tier("H", "judge-ops", "guard-ops"), "H")


if __name__ == "__main__":
    unittest.main()
