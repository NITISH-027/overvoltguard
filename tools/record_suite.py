"""Runs the whole test suite and records the real result in docs/registers/suite-result.json. The dashboard reads this file.
Run from the repo root:  PYTHONPATH=src:. python3 tools/record_suite.py"""

import json, os, sys, time, unittest

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(root)
t0 = time.time()
r = unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(
    unittest.defaultTestLoader.discover("tests", top_level_dir=".")
)
out = {
    "tests": r.testsRun,
    "failures": len(r.failures),
    "errors": len(r.errors),
    "skipped": len(r.skipped),
    "seconds": round(time.time() - t0, 1),
    "ran_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
    "command": "python3 tools/record_suite.py",
}
json.dump(out, open(os.path.join(root, "docs", "registers", "suite-result.json"), "w"), indent=1)
print(out)
sys.exit(0 if not (r.failures or r.errors) else 1)
