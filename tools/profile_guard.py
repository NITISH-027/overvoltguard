"""Measured profile of the guard hot paths, in process, DEV keys, temp state. Not a benchmark claim: one machine, one run, tier H.
Run: PYTHONPATH=src python3 tools/profile_guard.py [--top N]"""

import cProfile, io, os, pstats, shutil, sys, tempfile, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from ovg.service import GuardService, init_state


def timed(label, fn, n):
    t = time.perf_counter()
    for _ in range(n):
        fn()
    dt = (time.perf_counter() - t) * 1000
    print("%-34s n=%-4d total %8.1f ms   %7.2f ms/op" % (label, n, dt, dt / n))
    return dt


def main(top=0):
    d = tempfile.mkdtemp(prefix="ovg-prof-")
    init_state(d)
    svc = GuardService(d)
    ops = {
        "submit-task preview (policy+render)": lambda: svc.handle(
            {"op": "submit-task", "args": {"targets": ["MSG:a@example.com"], "preview": True}}
        ),
        "submit-task sign (policy+chain)": lambda: svc.handle(
            {"op": "submit-task", "args": {"targets": ["MSG:a@example.com"]}}
        ),
        "status": lambda: svc.handle({"op": "status", "args": {}}),
        "activity (chain read)": lambda: svc.handle({"op": "activity", "args": {}}),
    }
    for k, f in ops.items():
        timed(k, f, 30)
    print("chain records:", svc.handle({"op": "status", "args": {}}).get("chain_records"))
    if top:
        pr = cProfile.Profile()
        pr.enable()
        for _ in range(30):
            ops["submit-task sign (policy+chain)"]()
        pr.disable()
        s = io.StringIO()
        pstats.Stats(pr, stream=s).sort_stats("cumulative").print_stats(top)
        print(s.getvalue()[:6000])
    shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main(int(sys.argv[sys.argv.index("--top") + 1]) if "--top" in sys.argv else 0)
