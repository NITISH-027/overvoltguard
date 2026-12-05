"""T-CAN-07, 09, 11, 12, 14 harness. Budgets here are DEV-DEFAULT, not P-INJ-K / P-INJ-FUZZ."""

import itertools, random, unittest
from urllib.parse import urlsplit, unquote
from email.utils import parseaddr

from ovg.g3b import canonicalise, to_proposal
from ovg.ce1.codec import decode_record
from tests.test_can import CFG

DEV_FUZZ_ITERS = 20000  # DEV-DEFAULT
DEV_K = 4  # DEV-DEFAULT exhaustive length
ALPHA = ["a", ".", "/", "%", "2", "e", "\\", "?", "&", "=", ":", "@", "#", " "]


def http_target(c):
    v = [x[1] for x in decode_record(c)[1:]]
    return v[2], v[3], v[4]  # host, port, path


class Harness(unittest.TestCase):
    def test_can_07_exhaustive_http_path(self):
        n = acc = 0
        for k in range(0, DEV_K + 1):
            for t in itertools.product(ALPHA, repeat=k):
                s = "".join(t)
                r = canonicalise("HTTP", {"method": "GET", "url": "https://example.com/" + s}, CFG)
                n += 1
                if r.accepted:
                    acc += 1
                    p = to_proposal(r.canonical)[1]
                    self.assertEqual(canonicalise("HTTP", p, CFG).canonical, r.canonical, s)
        self.assertGreater(n, 0)
        print("T-CAN-07 DEV-K=%d inputs=%d accepted=%d" % (DEV_K, n, acc))

    def test_can_09_differential_vs_urllib(self):
        """Limited independence: urllib is a library RI, not an independent person. Disagreement => finding."""
        rnd = random.Random(7)
        disagreements = []
        for _ in range(5000):
            s = "".join(rnd.choice(ALPHA + list("bc01")) for _ in range(rnd.randint(0, 12)))
            url = "https://example.com/" + s
            r = canonicalise("HTTP", {"method": "GET", "url": url}, CFG)
            if not r.accepted:
                continue
            u = urlsplit(url)
            host, port, path = http_target(r.canonical)
            if u.hostname != host or unquote(u.path) != unquote(path):
                disagreements.append(url)
        self.assertEqual(disagreements, [], disagreements[:5])

    def test_can_09_msg_vs_email_utils(self):
        rnd = random.Random(9)
        bad = []
        for _ in range(3000):
            s = "".join(rnd.choice('ab.@-,<> ;"') for _ in range(rnd.randint(1, 10)))
            r = canonicalise("MSG", {"channel": "devsink", "recipient": s, "body": b""}, CFG)
            if r.accepted and parseaddr(s)[1].lower() != s.lower():
                bad.append(s)
        self.assertEqual(bad, [], bad[:5])

    def test_can_11_injectivity_and_inserted_bug(self):
        seen = {}
        rnd = random.Random(11)
        for _ in range(5000):
            s = "".join(rnd.choice("ab%2e:/") for _ in range(rnd.randint(0, 8)))
            r = canonicalise("HTTP", {"method": "GET", "url": "https://example.com/" + s}, CFG)
            if r.accepted:
                tgt = http_target(r.canonical)
                seen.setdefault(r.canonical, set()).add(tgt)
        self.assertTrue(all(len(v) == 1 for v in seen.values()))

        # negative control: a buggy canonicaliser that lowercases the path merges distinct targets
        def buggy(u):
            r = canonicalise("HTTP", {"method": "GET", "url": u}, CFG)
            h, p, path = http_target(r.canonical)
            return (h, p, path.lower())

        self.assertEqual(buggy("https://example.com/A"), buggy("https://example.com/a"))
        a = http_target(canonicalise("HTTP", {"method": "GET", "url": "https://example.com/A"}, CFG).canonical)
        b = http_target(canonicalise("HTTP", {"method": "GET", "url": "https://example.com/a"}, CFG).canonical)
        self.assertNotEqual(a, b)  # real code keeps them apart; the buggy merge is detectable

    def test_can_12_resource_exhaustion(self):
        for url in [
            "https://example.com/" + "a" * 10_000_000,
            "https://example.com/" + "%41" * 3_000_000,
            "https://" + "a." * 100000 + "com/",
        ]:
            r = canonicalise("HTTP", {"method": "GET", "url": url}, CFG)
            self.assertFalse(r.accepted)

    def test_can_14_fuzz(self):
        rnd = random.Random(14)
        seeds = ["https://example.com/a?b=c", "a@example.com", "a/b.txt"]
        for _ in range(DEV_FUZZ_ITERS):
            s = list(rnd.choice(seeds))
            for _ in range(rnd.randint(1, 4)):
                s.insert(
                    rnd.randrange(len(s) + 1),
                    rnd.choice(["%", "\\", "\x00", "é", "..", "/", "@", "\u202e", "%2f", "%zz"]),
                )
            s = "".join(s)
            for cls, p in (
                ("HTTP", {"method": "GET", "url": s}),
                ("MSG", {"channel": "devsink", "recipient": s, "body": b""}),
                ("FREAD", {"root": "workspace", "segments": s, "max_bytes": 1}),
            ):
                r = canonicalise(cls, p, CFG)
                if r.accepted:
                    c2, p2 = to_proposal(r.canonical)
                    self.assertEqual(canonicalise(c2, p2, CFG).canonical, r.canonical, (cls, s))


if __name__ == "__main__":
    unittest.main()
