"""T-ENC-01 to T-ENC-04: CE-1 encoding tests.

Honesty note: T-ENC-03 asks for an encoder written by someone other than the
first implementer. This suite contains one author, so the second encoder is an
independently written code path by the same author. The independence
requirement is class H and stays open in the register.
"""

import json
import unittest

from ovg.ce1.codec import (
    CE1Error,
    H,
    KD,
    Value,
    decode_field,
    decode_record,
    encode_field,
    encode_record,
    tagged,
)
from ovg.ce1.schema import Schema


def sample_values():
    return [
        ("S", "hello"),
        ("S", "université NFC"),
        ("B", b"\x00\x01\xff"),
        ("U", 0),
        ("U", (1 << 64) - 1),
        ("T", 1764864000000000),
        ("L", [("S", "a"), ("U", 3)]),
        ("N", None),
        ("R", [("S", "OVC1/x"), ("B", b"y")]),
    ]


class IndependentEncoder:
    """Second code path: builds the same bytes with separate logic."""

    @staticmethod
    def enc(v):
        tag, val = v
        if tag == "S":
            body = val.encode("utf-8")
        elif tag == "B":
            body = bytes(val)
        elif tag in ("U", "T"):
            body = int(val).to_bytes(8, byteorder="big")
        elif tag == "L":
            parts = [IndependentEncoder.enc(x) for x in val]
            body = len(val).to_bytes(4, "big") + b"".join(parts)
        elif tag == "N":
            body = b""
        elif tag == "R":
            body = b"".join(IndependentEncoder.enc(x) for x in val)
        out = bytearray()
        out += tag.encode("ascii")
        out += len(body).to_bytes(4, "big")
        out += body
        return bytes(out)


class TestEnc(unittest.TestCase):
    def test_T_ENC_01_round_trip(self):
        # positive: valid values round-trip; negative: out-of-domain refused
        for v in sample_values():
            data = encode_field(v)

            class R:  # local reader
                pass

        for v in sample_values():
            data = encode_field(v)
            back = decode_record(data)
            self.assertEqual(len(back), 1)
            self.assertEqual(back[0][0], v[0])
            self.assertEqual(back[0][1], v[1])
        with self.assertRaises(CE1Error):
            encode_field(("S", "bad\x00nul"))
        with self.assertRaises(CE1Error):
            encode_field(("S", "é"))  # combining accent, not NFC
        with self.assertRaises(CE1Error):
            encode_field(("U", -1))
        with self.assertRaises(CE1Error):
            encode_field(("U", 1 << 64))

    def test_T_ENC_02_noncanonical_refused(self):
        good = encode_field(("U", 5))
        self.assertEqual(decode_record(good)[0], ("U", 5))
        with self.assertRaises(CE1Error):  # trailing bytes
            decode_record(good + b"\x00")
        with self.assertRaises(CE1Error):  # wrong length on U
            decode_record(b"U" + (4).to_bytes(4, "big") + b"\x00" * 4)
        with self.assertRaises(CE1Error):  # unknown tag
            decode_record(b"Z" + (0).to_bytes(4, "big"))
        with self.assertRaises(CE1Error):  # truncated
            decode_record(good[:-1])
        with self.assertRaises(CE1Error):  # nonzero-length null
            decode_record(b"N" + (1).to_bytes(4, "big") + b"x")
        with self.assertRaises(CE1Error):  # list trailing bytes
            decode_record(b"L" + (5).to_bytes(4, "big") + (0).to_bytes(4, "big") + b"x")

    def test_T_ENC_03_cross_implementation_identity(self):
        for v in sample_values():
            a = encode_field(v)
            b = IndependentEncoder.enc(v)
            self.assertEqual(a, b, f"encoders differ on {v[0]}")

        # negative control: a seeded divergence is caught
        def divergent(v):
            out = bytearray(IndependentEncoder.enc(v))
            out[0] = ord("Q")
            return bytes(out)

        caught = False
        for v in sample_values():
            if encode_field(v) != divergent(v):
                caught = True
        self.assertTrue(caught)

    def test_T_ENC_04_length_boundaries(self):
        s_ok = "a" * 998
        self.assertEqual(decode_record(encode_field(("S", s_ok)))[0][1], s_ok)
        too_long = "a" * (1 << 20)  # above every DEV-DEFAULT P-LEN bound
        data = encode_field(("S", too_long))  # codec itself has no P-LEN; grammars do
        self.assertEqual(decode_record(data)[0][1], too_long)

    def test_domain_tags(self):
        p = encode_record([("S", "x")])
        d1 = H("OVC1-EFFECT", p)
        d2 = H("OVC1-CONTRACT", p)
        self.assertNotEqual(d1, d2)  # a signature input for one tag differs under another
        self.assertEqual(len(d1), 32)
        self.assertEqual(KD(b"k", "OVC1-REGKEY", p), KD(b"k", "OVC1-REGKEY", p))
        with self.assertRaises(CE1Error):
            tagged("OVC1-UNKNOWN", p)

    def test_schema(self):
        sch = Schema("OVC1/t", (("a", "S"), ("b", "U")))
        data = sch.build(a="hi", b=7)
        out = sch.parse(data)
        self.assertEqual(out, {"a": "hi", "b": 7})
        other = Schema("OVC1/u", (("a", "S"), ("b", "U")))
        with self.assertRaises(CE1Error):
            other.parse(data)  # CE-1-4: unknown schema id refused
        with self.assertRaises(CE1Error):
            sch.build(a="hi")  # missing field
        with self.assertRaises(CE1Error):
            sch.build(a="hi", b=1, z=2)  # unknown field


if __name__ == "__main__":
    unittest.main()
