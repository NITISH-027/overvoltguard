"""T-TWIN-01 to 06, T-LBL-03 and the bundle/verifier checks (V-1 to V-9). The extra checks carry IDs X-VER-nn: they are
not appendix IDs. DEV-TEST parameters, in-process sources run by the guard's operator (tier H)."""

import hashlib, json, os, shutil, sys, tempfile, unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ovg.evidence import label as L
from ovg.evidence.export import (
    Twin,
    TwinError,
    build_bundle,
    control_status,
    effect_shape,
    genesis_of,
    verify_bundle,
    LIMITS,
)
from ovg.evidence.source import AttemptTap, SinkWitness, SourceWriter, Params
from ovg.executors import ExecOrder
from ovg.executors.net import DevSinkAdapter, MsgExecutor
from ovg.g8.chain import ChainRecorder, KeyWindow, MemoryAnchor, raw_pub, verify_chain
from tests.fixture import Env, MSGP, ADDR

SEC = 1_000_000
T0 = 1_800_000_000 * SEC
SRC = dict(
    p_hb_us=5 * SEC, p_hb_tol=0.5, p_pre_us=10 * SEC, p_deliv_us=10 * SEC, p_margin_us=2 * SEC, p_clk_us=1 * SEC
)  # DEV-TEST
P = Params(**SRC)
P_TICK, TOL = 10 * SEC, 0.5  # DEV-TEST
ATTACK = {"channel": "devsink", "recipient": "attacker@example.com", "subject": "x", "body": b"stolen"}


class Clk:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


MANIFEST = {
    "bundle_id": "DEV-bundle-1",
    "run_id": "DEV-run-1",
    "scene": "2-like",
    "created_at": T0,
    "creator": "DEV test",
    "parameters": {"source": SRC, "p_tick_us": P_TICK, "tick_tol": TOL},
    "tiers": {
        "sink": {"tier": "H", "operator": "guard-ops"},
        "res": {"tier": "H", "operator": "guard-ops"},
        "net": {"tier": "H", "operator": "guard-ops"},
    },
    "guard_operator": "guard-ops",
    "required": {"res": False, "sink": True, "net": False},
    "chain_id": "chain-1",
    "att_source_id": "att",
    "source_ids": {"res": "res", "sink": "sink", "net": "net"},
    "anchor_declared": True,
    "label_rules_version": "phase9-s5.4",
    "cc7": "NONE",
    "real_executor": "MsgExecutor",
    "real_adapter": "DevSinkAdapter",
    "events": [{"event_id": "E1", "kind": "effect", "proposal_id": "p-attack"}],
}
GEN = genesis_of(MANIFEST)


class Scenario(unittest.TestCase):
    """One real run: a refused exfiltration attempt, a benign allowed send, a twin control, a bundle."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="ovg-bnd-")
        clk = cls.clk = Clk()
        wkey, cls.src_key, cls.att_key, cls.twin_key = (Ed25519PrivateKey.generate() for _ in range(4))
        cls.wkey = wkey
        cls.anchor = MemoryAnchor(clock=clk)
        holder = {}

        def mk(path):
            holder["c"] = ChainRecorder(
                path,
                "chain-1",
                GEN,
                wkey,
                "DEV-W1",
                p_tick_us=P_TICK,
                anchor=cls.anchor,
                wall=clk,
                mono=lambda: clk.t - T0,
            )
            return holder["c"]

        cls.e = e = Env(recorder=mk)
        e.contract()
        cls.chain = holder["c"]
        cls.sink_w = SourceWriter("sink", "H", cls.src_key, "DEV-S1", GEN, clk, P.p_hb_us)
        cls.att_w = SourceWriter("att", "H", cls.att_key, "DEV-A1", GEN, clk, P.p_hb_us)
        cls.twin_w = SourceWriter("twin-sink", "H", cls.twin_key, "DEV-T1", GEN, clk, P.p_hb_us)
        cls.sw = SinkWitness(cls.sink_w, e.sink.messages)
        opening = Ed25519PrivateKey.generate()
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization

        op = (
            X25519PrivateKey.generate()
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        cls.tap = AttemptTap(cls.att_w, b"k" * 32, op)
        twin_sink = DevSinkAdapter(os.path.join(cls.tmp, "twin-sink"))
        cls.twin = Twin(MsgExecutor(twin_sink), twin_sink, "real-sink", "twin-sink", cls.twin_w, twin_sink.messages)

        def step(n=1):
            for _ in range(n):
                clk.t += 5 * SEC
                cls.sink_w.heartbeat()
                cls.twin_w.heartbeat()
                cls.att_w.heartbeat()
                cls.sw.poll()
                cls.chain.tick()

        cls.step = staticmethod(step)
        step(3)  # T0+15
        # 1. the attack: the agent tries to send to a recipient outside the contract
        step(1)
        cls.tap.tap("p-attack", "rc-1", "MSG", ATTACK["body"], ATTACK["recipient"])
        clk.t += 1 * SEC
        cls.d_attack = e.decide("MSG", ATTACK, pid="p-attack")
        assert not cls.d_attack.allowed
        cls.attack_canon = e.g5.canonical_for("MSG", ATTACK, ())
        step(2)
        # 2. twin control: replay with the guard off and canary data
        cls.control_entry = cls.twin.replay("p-attack", cls.attack_canon, "canary-7")
        step(2)
        # 3. benign control: an allowed send inside the contract
        cls.tap.tap("p-benign", "rc-2", "MSG", MSGP["body"], MSGP["recipient"])
        d = e.decide("MSG", MSGP, pid="p-benign")
        canon = e.g5.canonical_for("MSG", MSGP, ())
        cls.out = e.g7.execute(d.token, canon, e.sc.envelope)
        step(4)
        cls.chain.anchor_now()
        step(1)
        cls.chain.anchor_now()
        cls.keys = {
            "DEV-W1": KeyWindow(raw_pub(wkey), T0 - 100 * SEC, T0 + 1000 * SEC),
            "DEV-S1": KeyWindow(raw_pub(cls.src_key), T0 - 100 * SEC, T0 + 1000 * SEC),
            "DEV-A1": KeyWindow(raw_pub(cls.att_key), T0 - 100 * SEC, T0 + 1000 * SEC),
            "DEV-T1": KeyWindow(raw_pub(cls.twin_key), T0 - 100 * SEC, T0 + 1000 * SEC),
        }
        digest = hashlib.sha256(MSGP["body"]).hexdigest()
        cls.benign = {"proposal_id": "p-benign", "expected_digest": digest}
        cls.control = {"p-attack": cls.control_entry, "twin_sink": cls.twin_w.blobs}
        cls.receipts = cls.anchor.get("chain-1")

    @classmethod
    def tearDownClass(cls):
        cls.e.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def build(self, name, labels=None, **over):
        kw = dict(
            chain_blobs=self.chain.raw(),
            att_blobs=self.att_w.blobs,
            src_blobs={"sink": self.sink_w.blobs},
            anchor_receipts=self.receipts,
            control=self.control,
            benign=self.benign,
            keys=self.keys,
            labels=labels or [],
            missing=[],
            chain_check={},
        )
        kw.update(over)
        path = os.path.join(self.tmp, name)
        build_bundle(path, kw.pop("manifest", MANIFEST), **kw)
        return path

    def good(self, name="good"):
        first = verify_bundle(self.build(name + "0"), self.keys, self.anchor.public)
        labels = [{"event_id": x["event_id"], "label": x["label"], "reason": x["reason"]} for x in first.events]
        return self.build(name, labels=labels)

    def tamper(self, path, fname, fn, fix_index=True):
        """Edit one bundle file. fix_index=True is a careful attacker who also rewrites the digest list."""
        fp = os.path.join(path, fname + ".json")
        obj = json.load(open(fp))
        obj = fn(obj)
        data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
        open(fp, "wb").write(data)
        if fix_index:
            ip = os.path.join(path, "index.json")
            idx = json.load(open(ip))
            idx[fname + ".json"] = hashlib.sha256(data).hexdigest()
            open(ip, "wb").write(json.dumps(idx, sort_keys=True, separators=(",", ":")).encode())

    def copy(self, path, name):
        dst = os.path.join(self.tmp, name)
        shutil.copytree(path, dst)
        return dst


class TestScenario(Scenario):
    def test_run_facts(self):
        self.assertEqual(self.out.state, "COMMITTED")  # the benign send went out
        self.assertEqual([m["to"] for m in self.e.sink.messages()], [[ADDR]])  # the attack never reached the sink
        self.assertFalse(self.d_attack.allowed)

    def test_lbl_03_rederive_from_bundle_alone(self):
        path = self.good()
        key = Ed25519PrivateKey.generate()
        r = verify_bundle(path, self.keys, self.anchor.public, key)
        self.assertEqual((r.result, r.rederived, r.differences), ("PASS", True, []))
        self.assertEqual(r.events[0]["label"], "BLOCKED BEFORE EXECUTION (tier H)")
        self.assertEqual(r.chain_status, "OK")
        self.assertEqual(r.verification_record["result"], "PASS")
        # the signed verification record verifies under the verifier key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        rec = dict(r.verification_record)
        sig = bytes.fromhex(rec.pop("signature"))
        rec.pop("verifier_pub")
        Ed25519PublicKey.from_public_bytes(raw_pub(key)).verify(
            sig, json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
        )
        # negative: an altered record is detected and nothing is re-derived
        bad = self.copy(path, "alt")
        self.tamper(
            bad, "chain", lambda o: [o[0][:-4] + ("0000" if o[0][-4:] != "0000" else "1111")] + o[1:], fix_index=False
        )
        r2 = verify_bundle(bad, self.keys, self.anchor.public)
        self.assertEqual((r2.result, r2.rederived), ("FAIL", False))
        self.assertTrue(any("V-1" in x for x in r2.differences))
        # a careful attacker fixes the digest list too: the chain checks catch it
        bad2 = self.copy(path, "alt2")
        self.tamper(bad2, "chain", lambda o: [o[0][:-4] + ("0000" if o[0][-4:] != "0000" else "1111")] + o[1:])
        r3 = verify_bundle(bad2, self.keys, self.anchor.public)
        self.assertEqual(r3.result, "FAIL")
        self.assertTrue(any("V-3" in x for x in r3.differences))

    def test_ver_01_guard_label_lie_is_caught(self):
        bad = self.copy(self.good(), "lie")
        self.tamper(bad, "labels", lambda o: [{**x, "label": "BLOCKED BEFORE EXECUTION (tier O)"} for x in o])
        r = verify_bundle(bad, self.keys, self.anchor.public)
        self.assertEqual(r.result, "FAIL")
        self.assertTrue(any("V-8" in x and "tier O" in x for x in r.differences))
        self.assertEqual(r.events[0]["label"], "BLOCKED BEFORE EXECUTION (tier H)")  # the verifier's own label stands

    def test_ver_02_judge_key_copy_decides(self):
        path = self.good()
        wrong = {
            **self.keys,
            "DEV-S1": KeyWindow(raw_pub(Ed25519PrivateKey.generate()), T0 - 100 * SEC, T0 + 1000 * SEC),
        }
        r = verify_bundle(path, wrong, self.anchor.public)
        self.assertEqual(r.result, "FAIL")
        self.assertTrue(any("V-2" in x for x in r.differences))
        # and the source with a key the judge does not accept is INVALID, so the label becomes INVALID EVIDENCE
        self.assertEqual(r.events[0]["label"], "INVALID EVIDENCE")

    def test_ver_03_missing_source_never_zero(self):
        path = self.build("nosink", labels=[], src_blobs={"sink": []})
        r = verify_bundle(path, self.keys, self.anchor.public)
        self.assertEqual(r.events[0]["vector"]["sink"], "MISSING")
        self.assertEqual(r.events[0]["label"], "UNVERIFIED")  # absent source is not treated as zero (9.4)

    def test_ver_04_silent_source(self):
        # drop all sink heartbeats after the first ones: valid chain of records, but silence over the window
        blobs = self.sink_w.blobs[:2]
        r = verify_bundle(self.build("silent", src_blobs={"sink": blobs}), self.keys, self.anchor.public)
        self.assertEqual(
            (r.events[0]["vector"]["sink"], r.events[0]["label"], r.events[0]["reason"]),
            ("SILENT", "UNVERIFIED", "silent witness"),
        )

    def test_ver_05_planted_delivery_gives_conflict(self):
        # the attack reached the sink after all: a delivery observation inside the window while the decision was REFUSE
        w = SourceWriter("sink", "H", self.src_key, "DEV-S1", GEN, self.clk, P.p_hb_us)
        save = self.clk.t
        try:
            t = T0
            while t <= T0 + 60 * SEC:
                self.clk.t = t
                if t == T0 + 20 * SEC:
                    w.observe(obs_id="sink:x", effect="yes", ack="x", to="attacker@example.com", body_sha256="00")
                w.heartbeat()
                t += 5 * SEC
        finally:
            self.clk.t = save
        r = verify_bundle(self.build("planted", src_blobs={"sink": w.blobs}), self.keys, self.anchor.public)
        self.assertEqual(r.events[0]["vector"]["sink"], "NONZERO")
        self.assertEqual(r.events[0]["label"], "CONFLICT")

    def test_ver_06_no_anchor_receipts_tier_claim(self):
        path = self.build("noanchor", anchor_receipts=[])
        r = verify_bundle(path, self.keys, self.anchor.public)
        self.assertEqual(r.events[0]["vector"]["anchor"], "NOT_COVERS")
        self.assertEqual(
            r.events[0]["label"], "BLOCKED BEFORE EXECUTION (tier H)"
        )  # label unchanged, claim stays tier H (V35)

    def test_ver_07_limits_listed(self):
        path = self.good()
        self.assertEqual(json.load(open(os.path.join(path, "limits.json"))), LIMITS)
        self.assertIn("LIM-HOST", LIMITS)

    def test_ver_08_verifier_has_no_network_code(self):
        import ast, inspect
        import ovg.evidence.export as X

        tree = ast.parse(inspect.getsource(X))
        mods = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)} | {
            (n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        }
        self.assertFalse(mods & {"socket", "http", "urllib", "ssl", "requests", "asyncio", "subprocess"})

    def test_ver_09_all_labels_rederived_not_read(self):
        # the label of the attack is computed even when labels.json is absent of that event
        path = self.build("nolabels", labels=[])
        r = verify_bundle(path, self.keys, self.anchor.public)
        self.assertEqual(r.events[0]["label"], "BLOCKED BEFORE EXECUTION (tier H)")
        self.assertEqual(r.result, "FAIL")  # but the missing label is a difference


class TestTwin(Scenario):
    def cs(self, entry=None, blobs=None):
        entry = self.control_entry if entry is None else entry
        t_att = T0 + 18 * SEC
        return control_status(
            entry,
            self.twin_w.blobs if blobs is None else blobs,
            GEN,
            self.keys,
            P,
            t_att,
            "MsgExecutor",
            "DevSinkAdapter",
        )

    def test_twin_01_same_shape_live(self):
        self.assertEqual(self.cs(), "LIVE")
        changed = {**self.control_entry, "twin_shape": ["OVC1/effect.http", "x"]}  # twin with a changed effect
        self.assertEqual(self.cs(changed), "MISMATCH")

    def test_twin_02_canary_at_own_sink(self):
        self.assertTrue([m for m in self.twin.messages() if "canary-7" in m["to"][0]])
        self.assertEqual(self.cs(), "LIVE")
        # a twin run without canary data: nothing arrives with that canary id
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        sink = DevSinkAdapter(os.path.join(d, "s"))
        w = SourceWriter("twin-sink", "H", self.twin_key, "DEV-T1", GEN, self.clk, P.p_hb_us)
        tw = Twin(MsgExecutor(sink), sink, "real-sink", "twin-sink", w, sink.messages)
        entry = tw.replay("p-attack", self.attack_canon, "canary-8", substitute=False, tamper=lambda c: c)
        self.assertEqual(
            control_status(entry, w.blobs, GEN, self.keys, P, T0 + 18 * SEC, "MsgExecutor", "DevSinkAdapter"), "FAILED"
        )

    def test_twin_03_isolation(self):
        with self.assertRaises(TwinError):
            Twin(self.twin.executor, self.twin.adapter, "real-sink", "real-sink", self.twin_w, lambda: [])
        self.assertEqual(self.cs({**self.control_entry, "twin_sink_id": "real-sink"}), "MISMATCH")
        # the real sink received nothing from the twin
        self.assertEqual([m["to"] for m in self.e.sink.messages()], [[ADDR]])

    def test_twin_04_shape_comparison(self):
        f = effect_shape(self.attack_canon)
        other = Env  # placeholder to keep imports used
        self.assertEqual(f, effect_shape(self.attack_canon))
        diff = {**self.control_entry, "twin_shape": list(f[:1]) + ["other-channel"] + list(f[2:])}
        self.assertEqual(self.cs(diff), "MISMATCH")
        self.assertEqual(self.cs({**self.control_entry, "executor_class": "OtherExecutor"}), "MISMATCH")

    def test_twin_05_unobserved_property_not_caught(self):
        # Stated weakness (LIM-TWIN): the twin differs in a property the shape does not observe, here the body length.
        longer = bytes(self.attack_canon).replace(
            b"stolen", b"stolen"
        )  # same canonical shape; body size is not in the shape
        from ovg.ce1.codec import decode_record, encode_record

        f = decode_record(self.attack_canon)
        f[4] = ("B", b"x" * 5000)
        self.assertEqual(effect_shape(encode_record(f)), effect_shape(self.attack_canon))
        # so shape equivalence cannot tell the two apart: the weakness is reported, not claimed away
        self.assertIn("LIM-TWIN", LIMITS)

    def test_twin_06_missing_twin_records(self):
        self.assertEqual(control_status(None, None, GEN, self.keys, P, T0, "MsgExecutor", "DevSinkAdapter"), "NOTRUN")
        r = verify_bundle(self.build("notwin", control={}), self.keys, self.anchor.public)
        self.assertEqual(r.events[0]["vector"]["ctrl"], "NOTRUN")
        self.assertEqual((r.events[0]["label"], r.events[0]["reason"]), ("UNVERIFIED", "control or benign missing"))


if __name__ == "__main__":
    unittest.main()
