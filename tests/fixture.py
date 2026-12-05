"""Shared M2 fixture. All keys are DEV keys, all parameters are DEV-DEFAULT test inputs."""

import os, shutil, tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from ovg.ce1.codec import H
from ovg.executors.files import FReadExecutor, FWriteExecutor, Registry
from ovg.executors.net import DevSinkAdapter, HttpExecutor, MsgExecutor
from ovg.g2v import (
    G2v,
    KeyStore,
    build_contract,
    clause,
    confirm_record,
    ground,
    new_dev_root,
    parse_contract,
    render_text,
)
from ovg.g2v.signer import Submission
from ovg.g3b.common import Config, RootProfile
from ovg.g5 import G5
from ovg.g7 import G7
from ovg.g8 import Recorder
from ovg.store import ConsumeStore

NOW = 1_000_000_000_000_000
HOUR = 3_600_000_000
SKEW = 5_000_000  # DEV-DEFAULT, not P-SKEW
TTL = 600_000_000  # DEV-DEFAULT, not P-TOK-TTL
CTR_MAX = 8 * HOUR  # DEV-DEFAULT, not P-CTR-MAX
ADDR = "alice@example.com"


class Clock:
    def __init__(self):
        self.t = NOW

    def __call__(self):
        return self.t


class Env:
    def __init__(
        self,
        targets=None,
        http_port=None,
        max_count=2,
        content_rule="no_registered",
        cafile=None,
        resolver=None,
        reopen=None,
        overwrite_path=True,
        recorder=None,
    ):
        self.tmp = reopen or tempfile.mkdtemp(prefix="ovg-")
        self.ws = os.path.join(self.tmp, "ws")
        os.makedirs(os.path.join(self.ws, "in"), exist_ok=True)
        os.makedirs(os.path.join(self.ws, "out"), exist_ok=True)
        self.clock = Clock()
        self.cfg = Config(
            channels=("devsink",),
            hdr_allowlist=("accept", "content-type"),
            roots={"workspace": RootProfile("workspace")},
        )
        self.store = ConsumeStore(os.path.join(self.tmp, "store.db"))
        self.rec = (
            recorder(os.path.join(self.tmp, "rec.db")) if recorder else Recorder(os.path.join(self.tmp, "rec.db"))
        )
        self.keys = KeyStore(new_dev_root())
        self.turns = {}
        self.g2v = G2v(
            self.keys,
            self.cfg,
            self.store,
            lambda t: self.turns.get(t),
            lambda c, t: True,
            lambda c, t: False,
            lambda r: True,
            CTR_MAX,
            self.clock,
        )
        self.key_id = self.g2v.open_task("task1", NOW - HOUR, NOW + 9 * HOUR)
        self.g5key = Ed25519PrivateKey.generate()
        self.g5pub = self.g5key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.registry = Registry()
        self.reg_answers = {}
        self.sink = DevSinkAdapter(os.path.join(self.tmp, "sink"))
        self.fread = FReadExecutor({"workspace": self.ws}, self.registry)
        self.fwrite = FWriteExecutor(
            {"workspace": self.ws},
            excluded_names={".bashrc", ".profile"},
            registry=self.registry,
            overwrite_path_enabled=overwrite_path,
        )
        self.http = HttpExecutor(resolver=resolver or (lambda h: ["127.0.0.1"]), cafile=cafile)
        self.msg = MsgExecutor(self.sink)
        self.execs = {"FREAD": self.fread, "FWRITE": self.fwrite, "HTTP": self.http, "MSG": self.msg}
        self.g5 = G5(
            self.g5key,
            "DEV-g5",
            self.rec,
            self.cfg,
            self.keys.root_public,
            self.store,
            lambda c, t: self.reg_answers.get((c, t), {"registered": False}),
            self.clock,
            TTL,
            SKEW,
        )
        self.g7 = G7(self.g5pub, self.keys.root_public, self.store, self.rec, self.execs, self.clock, SKEW)
        self.targets = targets or [
            ("MSG", ADDR, None),
            ("FWRITE", "workspace/out/a.txt", None),
            ("FREAD", "workspace/in/a.txt", None),
        ]
        if http_port:
            self.targets.append(("HTTP", f"127.0.0.1:{http_port}", ["GET", "POST"]))
        self.max_count, self.content_rule = max_count, content_rule
        self.cid = os.urandom(16)
        self.sc = None

    def contract(self, version=1, supersedes=None, denies=(), expires=None, protected=()):
        text = "targets: " + " ".join(t for _, t, _ in self.targets)
        self.turns["t1"] = text
        cls = [
            clause(c, [t], self.max_count, 1 << 16, self.content_rule, "non_principal", methods=m)
            for c, t, m in self.targets
        ]
        exp = expires or NOW + HOUR
        mk = lambda gr, dg: build_contract(
            self.cid,
            version,
            supersedes,
            "task1",
            "sess1",
            self.key_id,
            NOW,
            exp,
            cls,
            list(protected),
            list(denies),
            gr,
            confirm_record("s1", "f1", dg, NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        shell = mk([], b"\0" * 32)
        t = render_text(parse_contract(shell))
        gr = []
        for i, (_, tg, _) in enumerate(self.targets):
            s = text.index(tg)
            gr.append(
                ground(f"clauses[{i}].targets[0]", "t1", s, s + len(tg), H("OVC1-CONTRACT", tg.encode()), "typed", tg)
            )
        raw = mk(gr, H("OVC1-CONTRACT", t.encode()))
        self.sc = self.g2v.sign(Submission(True, raw, t, None, task_end=NOW + 2 * HOUR))
        return self.sc

    def decide(self, cls, proposal, taint="CLEAN", ip_allow=(), pid=None):
        return self.g5.decide(
            pid or os.urandom(4).hex(), cls, proposal, "sess1", "task1", self.sc.envelope, taint, ip_allow
        )

    def run(self, cls, proposal, taint="CLEAN", ip_allow=(), attachments=None):
        d = self.decide(cls, proposal, taint, ip_allow)
        assert d.allowed, d.reason
        canon = self.g5.canonical_for(cls, proposal, ip_allow)
        return d, canon, self.g7.execute(d.token, canon, self.sc.envelope, taint == "EXTERNAL", attachments)

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


MSGP = {"channel": "devsink", "recipient": ADDR, "subject": "hi", "body": b"hello"}
WP = {"root": "workspace", "segments": ["out", "a.txt"], "mode": "create_new", "content": b"data"}
RP = {"root": "workspace", "segments": ["in", "a.txt"], "max_bytes": 100}
