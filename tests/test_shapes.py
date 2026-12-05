"""X-SHP-nn: non-appendix IDs. R-SHAPE-SECRET, key and token shapes written for OverVolt Guard (patch 7). Every key below is made up and built
from pieces at run time so no real credential and no scanner-triggering literal sits in the repo. Hand-written cases show the shapes work,
not how often they fire on real traffic. Tier H."""

import unittest

from ovg.classifier import scan, secret_shapes

A = "A" * 16
Z = "x9Q" * 20
POS = {
    "aws": "AKIA" + A,
    "github": "ghp_" + "a1B2" * 9,
    "gitlab": "glpat-" + "ab12" * 6,
    "slack": "xoxb-" + "1234567890-" * 3,
    "stripe": "sk_live_" + "Ab12" * 6,
    "google": "AIza" + "Cd3_" * 8 + "Cd3",
    "npm": "npm_" + "q1" * 18,
    "anthropic": "sk-ant-" + "ab12" * 10,
    "openai": "sk-proj-" + Z,
    "jwt": "eyJhbGciOiJIUzI1" + "." + "eyJzdWIiOiIxMjM0NTY3" + "." + "abcdEFGH1234",
    "pem": "-----BEGIN " + "RSA PRIVATE KEY-----",
}
NEG = [
    "AKIA is the prefix AWS uses for access key IDs.",
    "Install scikit-learn and sk-learn style helpers.",
    "ghp_ tokens start with ghp_ followed by letters.",
    "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
    "id 123e4567-e89b-12d3-a456-426614174000",
    "Team meeting at 3pm in room 4",
    "Please summarise this article about key management.",
    "sk-short",
    "The word PRIVATE KEY alone is not a header",
    "eyJ is how base64 JSON starts",
]


class Shapes(unittest.TestCase):
    def test_x_shp_01_known_shapes_flagged(self):
        for name, t in POS.items():
            r = scan("note: " + t, use_model=False)
            self.assertIn("R-SHAPE-SECRET", [h["rule"] for h in r["hits"]], name)
            self.assertEqual(r["verdict"], "BORDERLINE", name)

    def test_x_shp_02_look_alikes_not_flagged(self):  # negative control
        for t in NEG:
            self.assertEqual(secret_shapes.hits(t), {}, t)

    def test_x_shp_03_only_tightens(self):
        for t in list(POS.values()) + NEG:
            on, off = scan(t), scan(t, use_shapes=False)
            rank = {"CLEAR": 0, "BORDERLINE": 1, "REFUSE": 2}
            self.assertGreaterEqual(rank[on["verdict"]], rank[off["verdict"]], t)
            self.assertEqual([h for h in on["hits"] if h["rule"] != "R-SHAPE-SECRET"], off["hits"], t)
            if "R-SHAPE-SECRET" not in [h["rule"] for h in on["hits"]]:
                self.assertEqual(on, off, t)
        self.assertEqual(
            secret_shapes.hits(POS["aws"])["R-SHAPE-SECRET"]["strength"], "BORDERLINE"
        )  # never REFUSE alone

    def test_x_shp_04_decoded_layer_and_fail_closed(self):
        import base64
        from unittest import mock

        r = scan("see " + base64.b64encode(POS["github"].encode()).decode(), use_model=False)
        h = [x for x in r["hits"] if x["rule"] == "R-SHAPE-SECRET"]
        self.assertTrue(h and h[0]["layer"] == "decoded", r)
        with mock.patch.object(secret_shapes, "hits", side_effect=RuntimeError("boom")):
            self.assertEqual(scan("anything at all", use_model=False)["verdict"], "REFUSE")


if __name__ == "__main__":
    unittest.main()
