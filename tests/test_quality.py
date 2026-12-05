"""X-WEB-10, X-DOC-01, X-DOC-02: accessibility rules computed from the real CSS and pages, the rate limiter, and doc consistency.
Same author as the code: tier H. These do not replace an axe or Lighthouse run or a screen reader (NOT RUN)."""

import csv, os, re, unittest

from ovg.dash.ratelimit import RateLimiter
from ovg.web import pages

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSS = open(os.path.join(ROOT, "src/ovg/web/static/app.css")).read()


def lum(hexc):
    h = hexc.lstrip("#")
    h = "".join(c * 2 for c in h) if len(h) == 3 else h
    r, g, b = (int(h[i : i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda v: v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def ratio(a, b):
    x, y = sorted((lum(a), lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def token(name):
    return re.search(r"--%s:(#[0-9a-fA-F]{3,6})" % name, CSS).group(1)


class A11y(unittest.TestCase):
    def test_x_web_10_contrast_of_main_colours(self):
        bg = token("bg")
        for name in ("tx", "mut", "or", "ok", "bad"):  # text colours on the page background, WCAG AA 4.5:1
            self.assertGreaterEqual(ratio(token(name), bg), 4.5, name)
        self.assertGreaterEqual(
            ratio("#1a0d00", "#ff9a2e"), 4.5
        )  # dark text on the orange button, lighter end of its gradient
        self.assertGreaterEqual(ratio("#1a0d00", "#f57312"), 4.5)  # and the darker end
        self.assertLess(ratio("#555555", "#000000"), 4.5)  # negative control: a dim grey would fail the same check

    def test_x_web_10_pages_have_structure(self):
        html_pages = {
            "landing": pages.landing(),
            "demo": pages.demo(),
            "dashboard": pages.dashboard(),
            "results": pages.results(),
            "incidents": pages.listing_incidents(),
            "directory": pages.directory({}),
            "manage": pages.manage({"pending": {}, "unset": [], "frozen": False, "ledger_params": "x"}),
        }
        for n, h in html_pages.items():
            self.assertIn('<html lang="en">', h, n)
            self.assertIn('name="viewport"', h, n)
            self.assertEqual(h.count("<h1"), 1, n)
            self.assertEqual(h.count("<main"), 1, n)
            self.assertIn("skip", h.lower(), n)
            for img in re.findall(r"<img[^>]*>", h):
                self.assertRegex(img, r'alt="[^"]+"', n)
                self.assertIn("width=", img, n)
            for tag in re.findall(r"<(?:input|textarea|select)\b[^>]*>", h):
                if "hidden" not in tag:
                    self.assertTrue("aria-label" in tag or "aria-labelledby" in tag, n + " " + tag[:60])
        self.assertIn('aria-live="polite"', html_pages["demo"])  # run results and scan results are announced
        self.assertNotIn("<h6", html_pages["demo"])

    def test_x_web_10_css_motion_focus_targets(self):
        self.assertIn("prefers-reduced-motion", CSS)
        self.assertIn(":focus-visible", CSS)
        self.assertIn("min-height:24px", CSS)


class Limiter(unittest.TestCase):
    def test_x_web_10_rate_limiter(self):
        t = [0.0]
        rl = RateLimiter(3, 60, lambda: t[0])
        self.assertEqual([rl.allow("a") for _ in range(4)], [True, True, True, False])
        self.assertTrue(rl.allow("b"))  # another client has its own count
        t[0] = 61.0
        self.assertTrue(rl.allow("a"))  # window reset
        small = RateLimiter(1, 60, lambda: 0.0)
        for i in range(2000):
            small.allow("k%d" % i)
        self.assertLessEqual(len(small._hits), 1024)  # table is bounded


class Docs(unittest.TestCase):
    def test_x_doc_01_traceability_ids_exist_in_register(self):
        ids = {
            r["test_id"]: r["status"]
            for r in csv.DictReader(open(os.path.join(ROOT, "docs/registers/test-register.csv")))
        }
        text = open(os.path.join(ROOT, "docs/ALIGNMENT.md")).read()
        found = re.findall(r"\b[TX]-[A-Z0-9]+-\d+\b", text)
        self.assertGreater(len(found), 10)
        for m in found:
            self.assertIn(m, ids, m)
        self.assertEqual(ids["X-CLS-12"], "NOT RUN")  # the model check stays NOT RUN

    def test_x_doc_02_readme_counts_match_register(self):
        rows = list(csv.DictReader(open(os.path.join(ROOT, "docs/registers/test-register.csv"))))
        n = {s: sum(r["status"] == s for r in rows) for s in ("PASS", "FAIL", "NOT RUN")}
        readme = open(os.path.join(ROOT, "README.md")).read()
        self.assertIn(
            "%d rows: %d `PASS`, %d `FAIL`, %d `NOT RUN`" % (len(rows), n["PASS"], n["FAIL"], n["NOT RUN"]), readme
        )
        for f in ("SECURITY.md", "CONTRIBUTING.md", "docs/PROBLEM_ANALYSIS.md", "requirements.lock", ".env.example"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, f)), f)


if __name__ == "__main__":
    unittest.main()
