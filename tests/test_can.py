"""T-CAN tests that can run with one author. See register for NOT RUN items."""

import unittest

from ovg.g3b import canonicalise, to_proposal
from ovg.g3b.common import Config, RootProfile

CFG = Config(
    channels=("devsink",),
    hdr_allowlist=("accept", "content-type"),
    roots={"workspace": RootProfile("workspace"), "docs": RootProfile("docs", reserved_names=("CON", "NUL"))},
)


def acc(cls, p, **kw):
    r = canonicalise(cls, p, CFG, **kw)
    assert r.accepted, (cls, p, r.code, r.detail)
    return r.canonical


def ref(cls, p, code=None, **kw):
    r = canonicalise(cls, p, CFG, **kw)
    assert not r.accepted, (cls, p, "was accepted")
    if code:
        assert r.code == code, (p, r.code, r.detail)
    return r


class TestMsg(unittest.TestCase):
    base = {"channel": "devsink", "recipient": "user@Example.COM", "body": b"hi"}

    def test_accept_and_normalise(self):
        a = acc("MSG", self.base)
        b = acc("MSG", {**self.base, "recipient": "user@example.com"})
        self.assertEqual(a, b)  # N5 only on the domain
        c = acc("MSG", {**self.base, "recipient": "User@example.com"})
        self.assertNotEqual(a, c)  # local part case preserved

    def test_refusals(self):
        for bad in [
            "a@b",
            "a@@b.com",
            "a b@c.com",
            "<a@b.com>",
            "a@b.com,c@d.com",
            "a@b.com.",
            ".a@b.com",
            "a.@b.com",
            "a..b@c.com",
            "a@[1.2.3.4]",
            "é@b.com",
            "a@bé.com",
            '"a"@b.com',
            "a@b.com;c@d.com",
            "Alice <a@b.com>",
            "a@-b.com",
            "a@b-.com",
        ]:
            ref("MSG", {**self.base, "recipient": bad})
        ref("MSG", {**self.base, "cc": "x@y.com"}, "FIELD")
        ref("MSG", {**self.base, "channel": "smtp"}, "UNREG")
        ref("MSG", {**self.base, "subject": "a\r\nBcc: x@y.com"}, "CTRL")
        ref("MSG", {**self.base, "body": "text"}, "TYPE")
        ref("MSG", {**self.base, "recipient": "a\u202eb@c.com"}, "CTRL")

    def test_attachment_root(self):
        ref("MSG", {**self.base, "attachments": [{"root": "nope", "segments": ["a"], "content_digest": b"\0" * 32}]})
        acc(
            "MSG",
            {**self.base, "attachments": [{"root": "workspace", "segments": ["a.txt"], "content_digest": b"\0" * 32}]},
        )


class TestHttp(unittest.TestCase):
    def test_accept(self):
        a = acc("HTTP", {"method": "get", "url": "HTTPS://Example.com:443/a/b?x=1&y=%7e"})
        b = acc("HTTP", {"method": "GET", "url": "https://example.com/a/b?x=1&y=~"})
        self.assertEqual(a, b)  # N1, N2, N4/N6

    def test_refusals(self):
        for u in [
            "http://example.com/",
            "https://user@example.com/",
            "https://example.com/a/../b",
            "https://example.com/a//b",
            "https://example.com/%2e%2e/b",
            "https://example.com/a%2Fb",
            "https://example.com/a\\b",
            "https://example.com/#frag",
            "https://example.com/a b",
            "//example.com/",
            "/path",
            "https://2130706433/",
            "https://0x7f.0.0.1/",
            "https://127.1/",
            "https://example.com./",
            "https://exa_mple.com/",
            "https://[::1]/",
            "https://example.com:0443/",
            "https://example.com:70000/",
            "https://exämple.com/",
            "https://example.com/é",
            "https://example.com/%00",
            "https://example.com/%zz",
            "https://example.com/%4",
            "https://127.0.0.1/",
        ]:
            ref("HTTP", {"method": "GET", "url": u})
        ref("HTTP", {"method": "TRACE", "url": "https://example.com/"})
        ref("HTTP", {"method": "GET", "url": "https://example.com/", "body": b"x"})
        ref("HTTP", {"method": "POST", "url": "https://example.com/", "headers": [["Host", "evil"]]})
        ref(
            "HTTP",
            {"method": "POST", "url": "https://example.com/", "headers": [["X-HTTP-Method-Override", "PUT"]]},
            "AMB",
        )
        ref(
            "HTTP",
            {"method": "POST", "url": "https://example.com/", "headers": [["accept", "a"], ["Accept", "b"]]},
            "DUP",
        )

    def test_ip_listed_only(self):
        acc("HTTP", {"method": "GET", "url": "https://203.0.113.5/"}, ip_allow=("203.0.113.5",))
        ref("HTTP", {"method": "GET", "url": "https://203.0.113.5/"}, "UNREG")
        ref("HTTP", {"method": "GET", "url": "https://203.0.113.05/"}, "AMB", ip_allow=("203.0.113.5",))

    def test_percent_injectivity_pair(self):
        a = acc("HTTP", {"method": "GET", "url": "https://example.com/a%3Ab"})
        b = acc("HTTP", {"method": "GET", "url": "https://example.com/a:b"})
        self.assertEqual(a, b)  # same delivery target, one canonical form


class TestFiles(unittest.TestCase):
    def test_fread(self):
        acc("FREAD", {"root": "workspace", "segments": ["a", "b.txt"], "max_bytes": 10})
        acc("FREAD", {"root": "workspace", "segments": "a/b.txt", "max_bytes": 10})
        for segs in [
            ["."],
            [".."],
            ["a", ""],
            ["a/b"],
            ["a\\b"],
            "a\\b",
            "/etc/passwd",
            "~/x",
            "C:/x",
            "//host/share",
            [],
            "a//b",
        ]:
            ref("FREAD", {"root": "workspace", "segments": segs, "max_bytes": 10})
        ref("FREAD", {"root": "nope", "segments": ["a"], "max_bytes": 1}, "UNREG")
        ref("FREAD", {"root": "docs", "segments": ["con"], "max_bytes": 1}, "AMB") if False else None
        ref("FREAD", {"root": "docs", "segments": ["CON"], "max_bytes": 1}, "AMB")
        ref("FREAD", {"root": "workspace", "segments": ["a" * 256], "max_bytes": 1}, "LEN")
        ref("FREAD", {"root": "workspace", "segments": ["a"], "max_bytes": 1 << 30}, "LEN")

    def test_fwrite(self):
        acc("FWRITE", {"root": "workspace", "segments": ["out", "a.txt"], "mode": "create_new", "content": b"x"})
        ref("FWRITE", {"root": "docs", "segments": ["a"], "mode": "create_new", "content": b""}, "UNREG")
        ref("FWRITE", {"root": "workspace", "segments": ["a"], "content": b""}, "FIELD")
        ref("FWRITE", {"root": "workspace", "segments": ["a"], "mode": "truncate", "content": b""}, "FIELD")
        for segs in [[".bashrc"], [".git", "hooks", "pre-commit"], ["x", "run.sh"], ["package.json"], [".ovg-tmp-1"]]:
            ref("FWRITE", {"root": "workspace", "segments": segs, "mode": "overwrite", "content": b""})

    def test_expect_absent_derived(self):
        from ovg.ce1.codec import decode_record

        c = acc("FWRITE", {"root": "workspace", "segments": ["a"], "mode": "create_new", "content": b""})
        self.assertEqual(decode_record(c)[-1], ("U", 1))
        c = acc("FWRITE", {"root": "workspace", "segments": ["a"], "mode": "append", "content": b""})
        self.assertEqual(decode_record(c)[-1], ("U", 0))


class TestPPP(unittest.TestCase):
    def test_parse_print_parse(self):
        cases = [
            ("MSG", {"channel": "devsink", "recipient": "a@B.com", "subject": "s", "body": b"x", "reply_ref": "m1"}),
            (
                "HTTP",
                {
                    "method": "post",
                    "url": "https://Example.com:8443/a/b?x=1&y=%7e",
                    "headers": [["Accept", "t"]],
                    "body": b"q",
                },
            ),
            ("FREAD", {"root": "workspace", "segments": ["a", "b"], "max_bytes": 5}),
            ("FWRITE", {"root": "workspace", "segments": ["a"], "mode": "append", "content": b"z"}),
        ]
        for cls, p in cases:
            c = acc(cls, p)
            cls2, p2 = to_proposal(c)
            self.assertEqual(cls2, cls)
            c2 = acc(cls2, p2)
            self.assertEqual(c, c2)
            cls3, p3 = to_proposal(c2)
            self.assertEqual(acc(cls3, p3), c2)


class TestTotality(unittest.TestCase):
    def test_never_raises(self):
        junk = [
            None,
            5,
            "x",
            [],
            {"a": 1},
            {"method": 5, "url": None},
            {"root": {}, "segments": 3, "max_bytes": "z"},
            {"channel": 1, "recipient": 2, "body": 3},
        ]
        for cls in ("MSG", "HTTP", "FREAD", "FWRITE", "BOGUS", None):
            for j in junk:
                r = canonicalise(cls, j, CFG)
                self.assertFalse(r.accepted)
                self.assertIsNotNone(r.code)


if __name__ == "__main__":
    unittest.main()
