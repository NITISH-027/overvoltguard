"""T-CTR-01 to 16. Keys are DEV keys. Parameter values below are DEV-DEFAULT test inputs, not spec values."""

import unittest

from ovg.ce1.codec import H
from ovg.g2v import (
    G2v,
    KeyStore,
    MemoryRevocations,
    Refusal,
    build_contract,
    clause,
    confirm_record,
    ground,
    new_dev_root,
    parse_contract,
    render_text,
    verify_contract,
)
from ovg.g2v.signer import Submission, TokenView
from ovg.g3b.common import Config, RootProfile

CFG = Config(channels=("devsink",), hdr_allowlist=("accept",), roots={"workspace": RootProfile("workspace")})
NOW = 1_000_000_000_000_000  # microseconds, test clock
HOUR = 3_600_000_000
SKEW = 5_000_000  # DEV-DEFAULT, not P-SKEW
CTR_MAX = 8 * HOUR  # DEV-DEFAULT, not P-CTR-MAX
TURN = "Please email alice@example.com the summary."
ADDR = "alice@example.com"
S0 = TURN.index(ADDR)


class Env:
    def __init__(self, **over):
        self.root = new_dev_root()
        self.keys = KeyStore(self.root)
        self.rev = MemoryRevocations()
        self.chain = []
        self.chain_up = True
        self.turns = {"t1": TURN}
        self.registry = lambda c, t: True
        self.lookalike = lambda c, t: False
        self.g = G2v(
            self.keys,
            CFG,
            self.rev,
            lambda tid: self.turns.get(tid),
            lambda c, t: self.registry(c, t),
            lambda c, t: self.lookalike(c, t),
            self._ack,
            CTR_MAX,
            lambda: NOW,
        )
        self.key_id = self.g.open_task("task1", NOW - HOUR, NOW + 9 * HOUR)
        self.cid = b"\x01" * 16

    def _ack(self, rec):
        if self.chain_up:
            self.chain.append(rec)
        return self.chain_up

    def sub(
        self,
        targets=(ADDR,),
        version=1,
        supersedes=None,
        expires=NOW + HOUR,
        grounds=None,
        cls="MSG",
        text_override=None,
        task_end=NOW + 2 * HOUR,
        **kw,
    ):
        cl = [clause(cls, list(targets), 2, 1000)]
        shell = build_contract(
            self.cid,
            version,
            supersedes,
            "task1",
            "sess1",
            self.key_id,
            NOW,
            expires,
            cl,
            [],
            [],
            [],
            confirm_record("s1", "f1", b"\0" * 32, NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        parsed = parse_contract(shell)
        text = render_text(parsed)
        gr = (
            grounds
            if grounds is not None
            else [
                ground(f"clauses[0].targets[{j}]", "t1", S0, S0 + len(t), H("OVC1-CONTRACT", t.encode()), "typed", t)
                for j, t in enumerate(targets)
            ]
        )
        raw = build_contract(
            self.cid,
            version,
            supersedes,
            "task1",
            "sess1",
            self.key_id,
            NOW,
            expires,
            cl,
            [],
            [],
            gr,
            confirm_record("s1", "f1", H("OVC1-CONTRACT", (text_override or text).encode()), NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        return Submission(
            channel_ok=kw.get("channel_ok", True),
            contract_bytes=raw,
            rendered_text=text,
            device_sig_ok=kw.get("device_sig_ok"),
            task_end=task_end,
            permitted_classes=kw.get("permitted", ("MSG", "HTTP", "FREAD", "FWRITE")),
        )

    def verify(self, sc, now=NOW, token=None, **kw):
        return verify_contract(sc.envelope, self.keys.root_public, self.rev, now, SKEW, token=token, **kw)


def tv(h, **kw):
    d = dict(task_id="task1", session_id="sess1", contract_hash=h, effect_class="MSG", target=ADDR)
    d.update(kw)
    return TokenView(**d)


def bad(t, sub_, code):
    n = len(t.chain)
    with t.assertRaises(Refusal) as cm:
        t.env.g.sign(sub_)
    t.assertEqual(cm.exception.code, code, cm.exception.detail)
    t.assertEqual(len(t.chain), n)  # no signature, no chain record


class T(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.chain = self.env.chain

    def test_01_valid(self):
        sc = self.env.g.sign(self.env.sub())
        c, h = self.env.verify(sc)
        self.assertEqual(h, sc.contract_hash)
        self.assertEqual(self.chain[-1]["op"], "sign")

    def test_02_s1(self):
        bad(self, self.env.sub(channel_ok=False), "S1")

    def test_03_s2(self):
        bad(self, self.env.sub(targets=("Alice@Example.com",)), "S2")  # domain case fine, local not; see below

    def test_04_s3(self):
        bad(self, self.env.sub(grounds=[]), "S3")
        self.env.turns.clear()
        bad(self, self.env.sub(), "S3U")

    def test_05_s4(self):
        self.env.registry = lambda c, t: False
        s = self.env.sub()
        # a non_principal target is allowed; a principal target needs the registry
        self.env.g.sign(s)
        e2 = Env()
        e2.registry = lambda c, t: False
        cl = clause("MSG", [ADDR], 2, 10, recipient_kind="principal")
        shell = build_contract(
            b"\x02" * 16,
            1,
            None,
            "task1",
            "sess1",
            e2.key_id,
            NOW,
            NOW + HOUR,
            [cl],
            [],
            [],
            [],
            confirm_record("s", "f", b"\0" * 32, NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        txt = render_text(parse_contract(shell))
        gr = [
            ground("clauses[0].targets[0]", "t1", S0, S0 + len(ADDR), H("OVC1-CONTRACT", ADDR.encode()), "typed", ADDR)
        ]
        raw = build_contract(
            b"\x02" * 16,
            1,
            None,
            "task1",
            "sess1",
            e2.key_id,
            NOW,
            NOW + HOUR,
            [cl],
            [],
            [],
            gr,
            confirm_record("s", "f", H("OVC1-CONTRACT", txt.encode()), NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        with self.assertRaises(Refusal) as cm:
            e2.g.sign(Submission(True, raw, txt, None, task_end=NOW + 2 * HOUR))
        self.assertEqual(cm.exception.code, "S4")
        e2.registry = lambda c, t: True
        e2.g.sign(Submission(True, raw, txt, None, task_end=NOW + 2 * HOUR))

    def test_06_s5_expiry(self):
        bad(self, self.env.sub(expires=NOW + 3 * HOUR), "S6X")  # beyond task end
        bad(self, self.env.sub(expires=NOW + 9 * HOUR, task_end=NOW + 20 * HOUR), "S6X")  # beyond CTR_MAX

    def test_09b_rendering_digest(self):
        bad(self, self.env.sub(text_override="something else"), "S4R")

    def test_07_s6_class(self):
        bad(self, self.env.sub(permitted=("HTTP",)), "S6")

    def test_08_s7_device(self):
        bad(self, self.env.sub(device_sig_ok=False), "S7D")

    def test_09_s8_consistency(self):
        bad(self, self.env.sub(targets=(ADDR, ADDR)), "S8")

    def test_10_noncanonical_clause(self):
        for t in ("alice@example.com.", "a b@example.com", "alice@EXAMPLE.com", "*@example.com", "any"):
            s = self.env.sub(targets=(t,), grounds=[])
            with self.assertRaises(Refusal) as cm:
                self.env.g.sign(s)
            self.assertIn(cm.exception.code, ("S2", "CL2"))
        self.assertEqual(self.chain, [])

    def test_11_amend(self):
        v1 = self.env.g.sign(self.env.sub())
        v2 = self.env.g.sign(self.env.sub(version=2, supersedes=v1.contract_hash))
        self.env.verify(v2)
        with self.assertRaises(Refusal) as cm:
            self.env.verify(v1)  # old version is not usable but its envelope is intact
        self.assertEqual(cm.exception.code, "SUPERSEDED")
        self.assertEqual(v1.contract["version"], 1)
        bad(self, self.env.sub(version=5, supersedes=v1.contract_hash), "S7")  # skipping a version

    def test_12_revocation(self):
        sc = self.env.g.sign(self.env.sub())
        self.env.verify(sc)
        self.env.g.revoke(sc.contract["contract_id"], "user")
        with self.assertRaises(Refusal) as cm:
            self.env.verify(sc)
        self.assertEqual(cm.exception.code, "REVOKED")
        # key revocation too
        e = Env()
        s2 = e.g.sign(e.sub())
        e.rev.revoke(e.key_id, NOW, "k", "a")
        with self.assertRaises(Refusal) as cm:
            e.verify(s2)
        self.assertEqual(cm.exception.code, "REVOKED")
        # register unreachable fails closed
        e3 = Env()
        s3 = e3.g.sign(e3.sub())
        e3.rev.up = False
        with self.assertRaises(Refusal) as cm:
            e3.verify(s3)
        self.assertEqual(cm.exception.code, "REVOKE_UNREACHABLE")

    def test_13_span_only_never_signs(self):
        # G2m offers only a span; no grounding record, no signature
        bad(self, self.env.sub(grounds=[]), "S3")

    def test_14_typed_store_down(self):
        self.env.turns.clear()
        bad(self, self.env.sub(), "S3U")

    def test_15_change_records(self):
        v1 = self.env.g.sign(self.env.sub())
        self.env.g.sign(self.env.sub(version=2, supersedes=v1.contract_hash))
        self.env.g.revoke(v1.contract["contract_id"], "x")
        self.assertEqual([r["op"] for r in self.chain], ["sign", "amend", "revoke"])
        # silent attempt: chain down, nothing released, nothing recorded
        self.env.chain_up = False
        with self.assertRaises(Refusal) as cm:
            self.env.g.sign(self.env.sub(version=3, supersedes=b"\0" * 32))
        self.assertEqual(cm.exception.code, "S8A")
        self.assertEqual(len(self.chain), 3)

    def test_16_expiry(self):
        sc = self.env.g.sign(self.env.sub())
        self.env.verify(sc, now=NOW + HOUR)  # in date
        self.env.verify(sc, now=NOW + HOUR + SKEW)  # edge of the skew bound
        with self.assertRaises(Refusal) as cm:
            self.env.verify(sc, now=NOW + HOUR + SKEW + 1)
        self.assertEqual(cm.exception.code, "EXPIRED")


class TestVC(unittest.TestCase):
    """V-C steps 1 to 11 with negative controls, plus tamper cases (T-ENC/T-CTR support)."""

    def setUp(self):
        self.e = Env()
        self.sc = self.e.g.sign(self.e.sub())
        self.reserve = lambda cid, i, mx: True

    def refuse(self, code, **kw):
        with self.assertRaises(Refusal) as cm:
            self.e.verify(self.sc, **kw)
        self.assertEqual(cm.exception.code, code, cm.exception.detail)

    def test_pass(self):
        self.e.verify(self.sc, token=tv(self.sc.contract_hash), count_reserve=self.reserve)

    def test_steps(self):
        h = self.sc.contract_hash
        self.refuse("CONTRACT", token=tv(h, session_id="other"), count_reserve=self.reserve)
        self.refuse("CONTRACT", token=tv(b"\1" * 32), count_reserve=self.reserve)
        self.refuse("NOCLAUSE", token=tv(h, target="bob@example.com"), count_reserve=self.reserve)
        self.refuse("NOCLAUSE", token=tv(h, effect_class="HTTP"), count_reserve=self.reserve)
        self.refuse("NOCLAUSE", token=tv(h, body_len=5000), count_reserve=self.reserve)
        self.refuse("COUNT", token=tv(h), count_reserve=lambda *a: False)
        self.refuse("COUNT", token=tv(h))  # no reserve function means fail closed

    def test_tamper(self):
        from ovg.g2v.signer import ENV

        env = bytearray(self.sc.envelope)
        for i in (len(env) // 2, len(env) - 5, 40, 120):
            b = bytearray(self.sc.envelope)
            b[i] ^= 1
            with self.assertRaises(Refusal):
                verify_contract(bytes(b), self.e.keys.root_public, self.e.rev, NOW, SKEW)
        with self.assertRaises(Refusal):
            verify_contract(self.sc.envelope + b"\0", self.e.keys.root_public, self.e.rev, NOW, SKEW)
        with self.assertRaises(Refusal):
            verify_contract(b"", self.e.keys.root_public, self.e.rev, NOW, SKEW)
        # wrong root key
        with self.assertRaises(Refusal):
            verify_contract(self.sc.envelope, KeyStore(new_dev_root()).root_public, self.e.rev, NOW, SKEW)

    def test_wrong_domain_signature(self):
        # a signature made over the bare hash with a different domain tag must not verify as a contract
        from ovg.ce1.codec import tagged

        e = self.e
        s2 = e.g.sign(e.sub(version=2, supersedes=self.sc.contract_hash))
        self.assertTrue(s2)
        # forge: sign the contract bytes under the TOKEN tag with the task key
        forged = e.keys.sign(e.key_id, H("OVC1-TOKEN", s2.envelope[:0] + s2.contract_hash))
        from ovg.g2v.signer import ENV

        p = ENV.parse(s2.envelope)
        env = ENV.build(
            contract=p["contract"],
            contract_hash=p["contract_hash"],
            signature=forged,
            key_id=p["key_id"],
            key_cert=p["key_cert"],
        )
        with self.assertRaises(Refusal):
            verify_contract(env, e.keys.root_public, e.rev, NOW, SKEW)

    def test_params_unset_fail_closed(self):
        with self.assertRaises(Refusal):
            verify_contract(self.sc.envelope, self.e.keys.root_public, self.e.rev, NOW, None)
        with self.assertRaises(Refusal):
            G2v(
                self.e.keys,
                CFG,
                self.e.rev,
                lambda t: None,
                lambda c, t: True,
                lambda c, t: False,
                lambda r: True,
                None,
                lambda: NOW,
            )

    def test_deny_first(self):
        e = Env()
        cl = clause("MSG", [ADDR], 2, 1000)
        from ovg.g2v import deny

        shell = build_contract(
            e.cid,
            1,
            None,
            "task1",
            "sess1",
            e.key_id,
            NOW,
            NOW + HOUR,
            [cl],
            [],
            [deny("MSG", "x@y.com")],
            [],
            confirm_record("s", "f", b"\0" * 32, NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        txt = render_text(parse_contract(shell))
        gr = [
            ground("clauses[0].targets[0]", "t1", S0, S0 + len(ADDR), H("OVC1-CONTRACT", ADDR.encode()), "typed", ADDR)
        ]
        raw = build_contract(
            e.cid,
            1,
            None,
            "task1",
            "sess1",
            e.key_id,
            NOW,
            NOW + HOUR,
            [cl],
            [],
            [deny("MSG", "x@y.com")],
            gr,
            confirm_record("s", "f", H("OVC1-CONTRACT", txt.encode()), NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        sc = e.g.sign(Submission(True, raw, txt, None, task_end=NOW + 2 * HOUR))
        with self.assertRaises(Refusal) as cm:
            e.verify(sc, token=tv(sc.contract_hash, target="x@y.com"), count_reserve=lambda *a: True)
        self.assertEqual(cm.exception.code, "DENY")


if __name__ == "__main__":
    unittest.main()
