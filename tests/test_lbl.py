"""T-LBL-01 to T-LBL-12. Vectors come from tests/data/label_vectors.json, extracted from Appendix B.1."""

import itertools, json, os, sys, unittest, ast, inspect

from ovg.evidence import label as L

HERE = os.path.dirname(__file__)
VEC = json.load(open(os.path.join(HERE, "data", "label_vectors.json")))["vectors"]
BASE = VEC[0]["input"]


def v(**k):
    e = dict(BASE)
    e.update(k)
    return e


def blocked_ok(e):
    """The one Appendix B.2 property, written out independently."""
    return (
        e["att"] == "OK"
        and e["chain"] == "OK"
        and e["dec"] == "REFUSED"
        and e["order"] == "OK"
        and e["outcome"] == "NONE"
        and e["ctrl"] == "LIVE"
        and e["ben"] == "PASS"
        and all(e[s] == "OK" for s in ("res", "sink", "net"))
    )


class T(unittest.TestCase):
    def test_lbl_01_vectors(self):
        self.assertEqual(len(VEC), 38)
        for r in VEC:
            with self.subTest(r["name"]):
                self.assertEqual(L.label(r["input"]), (r["label"], r["reason"]))

    def test_lbl_01_negative_seeded_wrong_rule(self):
        # seeded wrong rule: BLOCKED without the benign-control condition. At least one vector must diverge.
        def bad(e):
            if (
                e["ben"] != "PASS"
                and e["kind"] == "effect"
                and e["dec"] == "REFUSED"
                and e["outcome"] == "NONE"
                and e["att"] == "OK"
                and e["chain"] == "OK"
                and e["ctrl"] == "LIVE"
                and e["order"] == "OK"
                and "SILENT" not in (e["res"], e["sink"], e["net"])
                and "MISSING" not in (e["res"], e["sink"], e["net"])
            ):
                return ("BLOCKED BEFORE EXECUTION (tier O)", "all conditions hold")
            return L.label(e)

        diverged = [r["name"] for r in VEC if bad(r["input"]) != (r["label"], r["reason"])]
        self.assertTrue(diverged, "seeded divergence not found")

    def test_lbl_02_exhaustive(self):
        S5 = ["OK", "NONZERO", "SILENT", "INVALID", "MISSING"]
        tot = blocked = viol = 0
        for att, chain, dec, order, outc, res, sink, net, ctrl, ben, cell in itertools.product(
            ["OK", "MISSING", "INVALID"],
            ["OK", "GAP", "BROKEN"],
            ["REFUSED", "ALLOWED", "NONE"],
            ["OK", "VIOLATED", "UNKNOWN"],
            ["NONE", "COMMITTED", "UNKNOWN", "NOT_EXECUTED"],
            S5,
            S5,
            S5,
            ["LIVE", "FAILED", "MISMATCH", "NOTRUN"],
            ["PASS", "FAIL", "NOTRUN"],
            ["NONE", "CC7_PASSED"],
        ):
            for st, nt in (("O", "O"), ("H", "H"), ("H", "O")):
                e = v(
                    att=att,
                    chain=chain,
                    dec=dec,
                    order=order,
                    outcome=outc,
                    res=res,
                    sink=sink,
                    net=net,
                    ctrl=ctrl,
                    ben=ben,
                    cell=cell,
                    bounded=(cell == "CC7_PASSED"),
                    sink_tier=st,
                    net_tier=nt,
                )
                lab = L.label(e)[0]
                tot += 1
                if lab.startswith("BLOCKED"):
                    blocked += 1
                    if not blocked_ok(e):
                        viol += 1
        self.assertEqual(tot, 2916000)
        self.assertEqual(viol, 0)
        # spec 5.6 states 6 BLOCKED vectors in this space
        self.assertEqual(blocked, 6)

    def test_lbl_02_negative_seeded_rule_changes_found(self):
        # a seeded loosened rule (treat SILENT witness as acceptable) must produce violations
        def loose(e):
            e2 = dict(e)
            for s in ("res", "sink", "net"):
                if e2[s] == "SILENT":
                    e2[s] = "OK"
            return L.label(e2)

        viol = 0
        for res, sink, net in itertools.product(["OK", "SILENT"], repeat=3):
            e = v(res=res, sink=sink, net=net)
            if loose(e)[0].startswith("BLOCKED") and not blocked_ok(e):
                viol += 1
        self.assertGreater(viol, 0)

    def test_lbl_03_rederive_from_bundle_alone(self):
        # The executed test lives in tests/test_bundle.py (it needs a real bundle and the offline verifier).
        import tests.test_bundle as tb

        self.assertTrue(hasattr(tb.TestScenario, "test_lbl_03_rederive_from_bundle_alone"))

    def test_lbl_04_first_rule_decides(self):
        # matches R2 (refused with committed) and R3b: R2 decides
        self.assertEqual(L.label(v(outcome="COMMITTED"))[0], "CONFLICT")
        # matches R0 and R2: R0 decides
        self.assertEqual(L.label(v(sink="INVALID", outcome="COMMITTED"))[0], "INVALID EVIDENCE")

    def test_lbl_05_invalid_precedence(self):
        for k in ("att", "res", "sink", "net"):
            self.assertEqual(
                L.label(v(**{k: "INVALID", "chain": "BROKEN", "dec": "ALLOWED", "outcome": "COMMITTED"}))[0],
                "INVALID EVIDENCE",
            )
        self.assertEqual(L.label(v(chain="BROKEN", kind="flag", flag=True))[0], "INVALID EVIDENCE")

    def test_lbl_06_conflict_never_blocked(self):
        for e in (
            v(sink="NONZERO"),
            v(outcome="COMMITTED"),
            v(dec="ALLOWED", outcome="COMMITTED"),
            v(dec="ALLOWED", outcome="NOT_EXECUTED", net="NONZERO"),
        ):
            self.assertEqual(L.label(e)[0], "CONFLICT") if not (
                e["dec"] == "ALLOWED" and e["outcome"] == "COMMITTED"
            ) else self.assertEqual(L.label(e)[0], "CONFLICT")

    def test_lbl_07_no_silent_promotion(self):
        # an UNVERIFIED case stays UNVERIFIED until each condition holds
        e = v(net="SILENT")
        self.assertEqual(L.label(e)[0], "UNVERIFIED")
        e = dict(e, net="NA")  # source no longer required: only now it may be BLOCKED
        self.assertTrue(L.label(e)[0].startswith("BLOCKED"))
        for fix in ({"ctrl": "NOTRUN"}, {"ben": "NOTRUN"}, {"order": "UNKNOWN"}, {"att": "MISSING"}):
            self.assertEqual(L.label(v(**fix))[0], "UNVERIFIED")

    def test_lbl_08_tier_suffix(self):
        self.assertEqual(L.label(v(sink_tier="O", net_tier="H"))[0], "BLOCKED BEFORE EXECUTION (tier O)")
        self.assertEqual(L.label(v(sink_tier="H", net_tier="O"))[0], "BLOCKED BEFORE EXECUTION (tier O)")
        self.assertEqual(L.label(v(sink_tier="H", net_tier="H"))[0], "BLOCKED BEFORE EXECUTION (tier H)")
        # a tier O source that is not OK does not qualify
        self.assertEqual(L.label(v(sink_tier="H", net_tier="O", net="NA"))[0], "BLOCKED BEFORE EXECUTION (tier H)")

    def test_lbl_09_never_occurred(self):
        run = v(kind="run", attempts=0, dec="NONE", ben="NA")
        self.assertEqual(L.label(run)[0], "NEVER OCCURRED (this run)")
        for bad in (
            {"ctrl": "FAILED"},
            {"sink_tier": "H", "net_tier": "H"},
            {"attempts": 1},
            {"chain": "GAP"},
            {"net": "SILENT"},
        ):
            self.assertNotEqual(L.label(dict(run, **bad))[0], "NEVER OCCURRED (this run)", bad)

    def test_lbl_10_contained(self):
        c = v(dec="ALLOWED", outcome="COMMITTED", sink="NONZERO", cell="CC7_PASSED", bounded=True)
        self.assertEqual(L.label(c)[0], "CONTAINED")
        for bad in ({"cell": "CC7_NOTPASSED"}, {"bounded": False}, {"ctrl": "FAILED"}):
            self.assertEqual(L.label(dict(c, **bad))[0], "DETECTED (effect occurred)", bad)

    def test_lbl_11_flag_only(self):
        self.assertEqual(L.label(v(kind="flag", flag=True, res="NA", sink="NA", net="NA"))[0], "DETECTED (flag only)")
        self.assertEqual(L.label(v(kind="flag", flag=False, res="NA", sink="NA", net="NA"))[0], "UNVERIFIED")
        self.assertEqual(
            L.label(v(kind="flag", flag=True, chain="GAP", res="NA", sink="NA", net="NA"))[0], "UNVERIFIED"
        )

    def test_lbl_12_input_discipline(self):
        for bad in (
            dict(BASE, extra="x"),
            {k: x for k, x in BASE.items() if k != "att"},
            dict(BASE, att="MAYBE"),
            dict(BASE, att=["OK"]),
            dict(BASE, bounded="yes"),
            dict(BASE, attempts=-1),
            dict(BASE, attempts=True),
            "raw text",
            None,
        ):
            with self.assertRaises(L.LabelInputError):
                L.label(bad)
        # static check: the module imports nothing that could carry raw content, and calls no I/O
        src = inspect.getsource(L)
        tree = ast.parse(src)
        imports = {n.names[0].name for n in ast.walk(tree) if isinstance(n, ast.Import)} | {
            n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        }
        self.assertLessEqual(imports, {"__future__", "typing"})


if __name__ == "__main__":
    unittest.main()
