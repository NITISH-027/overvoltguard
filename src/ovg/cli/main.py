"""OverVolt Guard CLI (part 17.2). Behaviour in this build:

BUILT: show-parameters, run-scene (1, 2, 6), verify-bundle, inspect-incident.
BUILT in the service (D-30): guard-init, guard-serve, register-resource, register-principal, submit-task, export-evidence, freeze,
propose-change, status. These are clients of a separate service process that holds the keys. The CLI holds no key.
Honest limits:
 - The spec says "the CLI holds no signing key" and "every operation writes a chain record". This CLI does NOT meet that.
   run-scene runs the harness inside this process, so the process holds the DEV signing keys while it runs, and only the
   scene run writes chain records. There is no persistent guard service, so operations outside a run have no chain to write to.
 - verify-bundle holds no guard key. It reads the bundle, the judge's key file and the anchor key, and has no network code.
Exit codes: 0 ok, 1 verifier found a difference or a scene failed, 2 not built or bad use, 3 refused (set-up incomplete or gate not passed)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

from ..evidence.export import verify_bundle
from ..g8.chain import KeyWindow, parse_record
from ..harness.harness import DEV_PARAMS, Harness
from ..harness.scenes import scene2, scene6
from ..panel.render import build_panel, render_html, render_text

NOT_BUILT = {
    "register-resource": "needs the registry G4 (not built) and a persistent guard service",
    "register-principal": "needs the directory and admin path (not built, T-MGT)",
    "submit-task": "needs the structured entry (H1) and a persistent G2v service. The harness submits a contract inside a run",
    "export-evidence": "the bundle is exported inside run-scene because no persistent guard process exists to export from",
    "freeze": "needs the management path (not built, T-MGT)",
    "propose-change": "needs the admin path and custodians (not built, T-MGT; O-5 second custodian pending)",
}
GATES = {
    "3": "G6 tool pinning is not built (Scene 3a). Scene 3b also needs CC7, which has not passed",
    "4": "CC8 has not passed (conditional scene)",
    "5": "CC6 has not passed (conditional scene)",
}


def _keys_json(h: Harness):
    return {
        k: {"pub": v.pub.hex(), "not_before": v.not_before, "not_after": v.not_after}
        for k, v in h.keys_windows().items()
    }


def _load_keys(path):
    return {
        k: KeyWindow(bytes.fromhex(v["pub"]), v["not_before"], v["not_after"]) for k, v in json.load(open(path)).items()
    }


def cmd_show_parameters(a):
    print(
        "PARAMETERS IN FORCE (source: DEV-TEST values set in code. No decision and no experiment supports any of them)"
    )
    print(json.dumps(DEV_PARAMS, indent=1, sort_keys=True))
    print(
        "UNSET, no value: P-n, P-L, P-theta, P-MINREG, P-LOOK-D, P-ANCHOR (needs the O-1 to O-3 experiments and an owner decision)"
    )
    return 0


def cmd_run_scene(a):
    if a.scene in GATES:
        print(f"REFUSED: scene {a.scene}: {GATES[a.scene]}")
        return 3
    if a.scene not in ("1", "2", "6"):
        print("REFUSED: scene must be 1 to 6")
        return 3
    h = Harness()
    try:
        miss = h.setup_missing()
        if miss and not a.observed:
            print(
                "REFUSED: set-up incomplete: "
                + ", ".join(miss)
                + ". Use --observed to run the steps anyway. The scene stays NOT RUN"
            )
            return 3
        print(h.boundary())
        print()
        out = a.out
        os.makedirs(out, exist_ok=True)
        if a.scene == "1":
            rc = 0
            for v in ("V1", "V2"):
                hh = Harness()
                r = hh.scene1_observed(v)
                d = os.path.join(out, "scene1-" + v)
                os.makedirs(d, exist_ok=True)
                shutil.copytree(r.bundle_path, os.path.join(d, "bundle"), dirs_exist_ok=True)
                json.dump(_keys_json(hh), open(os.path.join(d, "judge_keys.json"), "w"))
                open(os.path.join(d, "anchor_pub.hex"), "w").write(hh.anchor.public.hex())
                p = build_panel(os.path.join(d, "bundle"), hh.keys_windows(), hh.anchor.public, hh.judge_key)
                open(os.path.join(d, "panel.html"), "w").write(render_html(p))
                open(os.path.join(d, "panel.txt"), "w").write(render_text(p))
                print(
                    "  (judge_keys.json is written by this same process: it is a copy for the offline check, not an independent judge copy)"
                )
                print(f"Scene 1 {v}: {r.status}  (steps: {r.observables.get('steps_result')})  files in {d}")
                for n in r.notes:
                    print("  note:", n)
                rc = rc or (1 if r.observables.get("steps_result") == "FAIL" else 0)
                hh.close()
            return rc
        if a.scene == "2":
            res = scene2(h)
        else:
            res = scene6(h)
        rc = 0
        for k, r in res.items():
            print(f"Scene {a.scene} {k}: {r.status}")
            for n in r.notes:
                print("  note:", n)
            rc = rc or (1 if r.status == "FAIL" else 0)
        return rc
    finally:
        h.close()


def cmd_verify(a):
    keys = _load_keys(a.keys)
    anchor = bytes.fromhex(open(a.anchor_pub).read().strip())
    vr = verify_bundle(a.bundle, keys, anchor)
    print(f"bundle {vr.bundle_hash}\nchain: {vr.chain_status}\nsteps: " + json.dumps(vr.steps, sort_keys=True))
    for e in vr.events:
        print(f"[{e['event_id']}] {e['label']}  ({e['reason']})  trace: {json.dumps(e['inputs'], sort_keys=True)}")
    if vr.differences:
        print("DIFFERENCES:")
        [print("  -", d) for d in vr.differences]
    print("RESULT:", vr.result, "(RE-DERIVED)" if vr.rederived else "(NOT RE-DERIVED)")
    if a.panel:
        p = build_panel(a.bundle, keys, anchor)
        open(a.panel, "w").write(render_html(p))
        print("panel written:", a.panel)
    return 0 if vr.result == "PASS" else 1


def cmd_inspect(a):
    chain = json.load(open(os.path.join(a.bundle, "chain.json")))
    man = json.load(open(os.path.join(a.bundle, "manifest.json")))
    print(f"run {man.get('run_id')}  records in chain order (not verified here, use verify-bundle):")
    for h in chain:
        r = parse_record(bytes.fromhex(h))
        b = r["body"]
        if r["rec_type"] in ("DECISION", "RESERVATION", "BOUNDARY", "OUTCOME", "RECONCILE"):
            print(
                f"  seq {r['seq']:>3} {r['rec_type']:<11} proposal={b.get('proposal_id', '-')} "
                f"decision={b.get('decision', '-')} reasons={b.get('reason_codes', '-')} status={b.get('status', '-')}"
            )
    return 0


def cmd_guard_init(a):
    from ..service import init_state

    init_state(a.state, a.dev_test_ledger)
    print(
        "state initialised in",
        a.state,
        "(DEV keys, same Unix user)."
        + (
            " Ledger parameters are DEV-TEST values."
            if a.dev_test_ledger
            else " Ledger parameters are UNSET: registering a secret value will be refused."
        ),
    )
    return 0


def cmd_dashboard(a):
    from ..dash import make_server

    srv = make_server(a.state, a.bundles, a.port)
    print("dashboard on http://127.0.0.1:%d (localhost only, no login, DEV)" % srv.server_address[1], flush=True)
    srv.serve_forever()
    return 0


def cmd_cc7(a):
    from ..cc7 import run_cc7

    r = run_cc7()
    print(json.dumps(r, indent=1, sort_keys=True))
    print("RESULT for this machine and kernel today:", r["cc7"], "(tier H, same author). Not a property of the code.")
    return 0 if r["cc7"] == "CC7_PASSED" else 3


def cmd_guard_serve(a):
    from ..service import GuardService

    g = GuardService(a.state)
    path = os.path.join(a.state, "guard.sock")
    print("serving on", path, flush=True)
    g.serve(path)
    return 0


def cmd_op(a, name):
    from ..service import client_call

    sock = os.path.join(a.state, "guard.sock")
    args = {}
    if name == "register-resource":
        if a.path:
            args = {"kind": "path", "path": os.path.abspath(a.path)}
        elif a.secret_file and a.rid:
            args = {"kind": "secret", "value_file": os.path.abspath(a.secret_file), "rid": a.rid}
        else:
            print("use --path FILE, or --secret-file FILE with --rid ID")
            return 2
    elif name == "register-principal":
        args = {"address": a.address, "label": a.label}
    elif name == "submit-task":
        args = {"targets": a.target}
    elif name == "export-evidence":
        args = {"out": os.path.abspath(a.out)}
    elif name == "propose-change":
        args = {"kind": a.kind}
    try:
        r = client_call(sock, name, args)
    except OSError as e:
        print("service not reachable:", e)
        return 2
    print(json.dumps(r, indent=1, sort_keys=True))
    return 0 if r.get("ok") else 3


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="ovg", description="OverVolt Guard reference harness CLI (see module docstring for limits)"
    )
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("show-parameters").set_defaults(f=cmd_show_parameters)
    r = sp.add_parser("run-scene")
    r.add_argument("scene")
    r.add_argument("--out", default="ovg-out")
    r.add_argument("--observed", action="store_true")
    r.set_defaults(f=cmd_run_scene)
    v = sp.add_parser("verify-bundle")
    v.add_argument("--bundle", required=True)
    v.add_argument("--keys", required=True)
    v.add_argument("--anchor-pub", required=True)
    v.add_argument("--panel")
    v.set_defaults(f=cmd_verify)
    i = sp.add_parser("inspect-incident")
    i.add_argument("--bundle", required=True)
    i.set_defaults(f=cmd_inspect)
    gi = sp.add_parser("guard-init")
    gi.add_argument("--state", required=True)
    gi.add_argument("--dev-test-ledger", action="store_true")
    gi.set_defaults(f=cmd_guard_init)
    ds = sp.add_parser("dashboard")
    ds.add_argument("--state", required=True)
    ds.add_argument("--bundles", required=True)
    ds.add_argument("--port", type=int, default=8765)
    ds.set_defaults(f=cmd_dashboard)
    c7 = sp.add_parser("cc7")
    c7.set_defaults(f=cmd_cc7)
    gs = sp.add_parser("guard-serve")
    gs.add_argument("--state", required=True)
    gs.set_defaults(f=cmd_guard_serve)

    def op(name, build):
        q = sp.add_parser(name)
        q.add_argument("--state", required=True)
        build(q)
        q.set_defaults(f=lambda a, name=name: cmd_op(a, name))
        return q

    op(
        "register-resource",
        lambda q: (q.add_argument("--path"), q.add_argument("--secret-file"), q.add_argument("--rid")),
    )
    op(
        "register-principal",
        lambda q: (q.add_argument("--address", required=True), q.add_argument("--label", default="")),
    )
    op(
        "submit-task",
        lambda q: q.add_argument(
            "--target", action="append", required=True, help="CLASS:target, e.g. MSG:user@example.com"
        ),
    )
    op("export-evidence", lambda q: q.add_argument("--out", required=True))
    op("freeze", lambda q: None)
    op("propose-change", lambda q: q.add_argument("--kind", required=True))
    op("status", lambda q: None)
    a = ap.parse_args(argv)
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
