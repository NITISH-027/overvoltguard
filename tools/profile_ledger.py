"""Measured time of the secret scan (Ledger.match) on payloads of different sizes. DEV-TEST ledger values, temp db, one machine, tier H.
Run: PYTHONPATH=src:. python3 tools/profile_ledger.py"""

import base64, os, sys, tempfile, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from ovg.ledger import Ledger, LedgerParams

DEV = dict(
    p_n=4, p_l=8, p_theta=0.5, p_theta_alert=0.25, p_minreg=8, p_depth=2, p_rate=50
)  # DEV-TEST, not P-n, P-L, P-theta
SECRET = "sk-test-DEVONLY-0123456789abcdef"
L = Ledger(os.path.join(tempfile.mkdtemp(), "l.db"), b"k" * 32, LedgerParams(**DEV))
L.register("r1", SECRET)
res = {}
for size in (200, 2000, 10000):
    plain = ("lorem ipsum dolor sit amet " * (size // 27 + 1))[:size]
    leak = plain[: size // 2] + " " + base64.b64encode(SECRET.encode()).decode() + " " + plain[size // 2 :]
    for label, p in (("clean", plain), ("with encoded secret", leak)):
        t = time.perf_counter()
        pos, run, capped = L.match(p)
        dt = (time.perf_counter() - t) * 1000
        print("%-22s %6d chars  %9.1f ms  rids=%s capped=%s run=%s" % (label, len(p), dt, sorted(pos), capped, run))
        res[(size, label)] = (sorted((r, sorted(v)) for r, v in pos.items()), run, capped)
import hashlib

print("RESULT-DIGEST", hashlib.sha256(repr(sorted(res.items())).encode()).hexdigest()[:16])
