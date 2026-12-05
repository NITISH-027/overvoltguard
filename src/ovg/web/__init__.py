"""Web UI data layer (D-37). Every number the pages show is computed here from the register, the service chain, the bundles
and real operations. Nothing is typed in. The pages themselves are in the pages package and static/.
Limits: tier H, same author. The demo operations run the real harness and the real service, but the judge keys for a demo bundle are
written by the same process, so a PASS here is not independent evidence. Scene 1 keeps its NOT RUN label (no outside network tap)."""

from __future__ import annotations

import csv
import json
import os
import shutil
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[3]
STATIC = Path(__file__).resolve().parent / "static"

# Which register group counts toward which area. Written down here so the bars can be checked by hand.
AREAS = OrderedDict(
    [
        (
            "Core guard",
            [
                "T-AUTH",
                "T-CAN",
                "T-CHN",
                "T-CTR",
                "T-DEC",
                "T-ENC",
                "T-EXE",
                "T-EXIT",
                "T-LBL",
                "T-LIN",
                "T-TOK",
                "X-HRN",
                "X-CLI",
                "X-SVC",
                "X-DSH",
                "X-WIRE",
                "X-WEB",
                "X-CLS",
                "X-DOC",
            ],
        ),
        ("Management", ["T-MGT"]),
        ("Containment", ["T-CC7", "X-CC7", "X-SEP", "X-RES"]),
        ("Ledger", ["T-LED", "X-LED", "T-PIN", "X-PIN"]),
        ("Directory", ["T-DIR", "X-DIR"]),
        ("Evidence", ["T-ATT", "T-TWIN", "T-WIT", "T-PNL", "X-PNL", "X-VER"]),
        ("Scenes", ["T-SCN", "X-SC", "X-SC2"]),
        ("Trained model", ["X-MDL", "X-AGT", "X-ARN", "X-AXR", "X-SHP", "X-INJ", "X-WIN", "X-CTR"]),
    ]
)


def register_rows() -> List[Dict]:
    with open(ROOT / "docs" / "registers" / "test-register.csv", newline="") as f:
        return list(csv.DictReader(f))


_STATS_CACHE: Dict = {}


def register_stats() -> Dict:
    """Register counts by area. Cached until the CSV file changes (checked by its modification time), so the page does not re-read it on every call."""
    f = ROOT / "docs" / "registers" / "test-register.csv"
    key = (f.stat().st_mtime_ns, f.stat().st_size)
    if _STATS_CACHE.get("key") != key:
        _STATS_CACHE.update(key=key, value=_compute_stats())
    return _STATS_CACHE["value"]


def _compute_stats() -> Dict:
    rows = register_rows()
    tot = {"total": len(rows), "pass": 0, "fail": 0, "not_run": 0}  # nosec B105 (a count named "pass", not a password)
    by_group: Dict[str, Dict[str, int]] = {}
    for r in rows:
        k = {"PASS": "pass", "FAIL": "fail", "NOT RUN": "not_run"}.get(r["status"], "fail")  # nosec B105
        tot[k] += 1
        g = by_group.setdefault(r["group"], {"pass": 0, "fail": 0, "not_run": 0})  # nosec B105
        g[k] += 1
    areas, seen = [], set()
    for name, groups in AREAS.items():
        a: Dict[str, Any] = {"area": name, "groups": groups, "pass": 0, "fail": 0, "not_run": 0}  # nosec B105
        for g in groups:
            seen.add(g)
            for k, v in by_group.get(g, {}).items():
                a[k] += v
        a["total"] = a["pass"] + a["fail"] + a["not_run"]
        a["pct"] = round(100 * a["pass"] / a["total"]) if a["total"] else None
        areas.append(a)
    unmapped = sorted(g for g in by_group if g not in seen)
    scenes = []
    for g in ("T-SCN", "X-SC", "X-SC2"):
        v = by_group.get(g)
        if v:
            t = sum(v.values())
            scenes.append(
                {
                    "area": g,
                    "pass": v["pass"],
                    "fail": v["fail"],
                    "not_run": v["not_run"],
                    "total": t,
                    "pct": round(100 * v["pass"] / t),
                }
            )
    worst = max((a for a in areas if a["total"]), key=lambda a: a["not_run"] / a["total"])
    return {
        **tot,
        "areas": areas,
        "scenes": scenes,
        "unmapped_groups": unmapped,
        "most_not_run": worst["area"],
        "note": "most_not_run is the area with the highest share of NOT RUN rows",
    }


def suite_result() -> Optional[Dict]:
    p = ROOT / "docs" / "registers" / "suite-result.json"
    try:
        return json.loads(Path(p).read_text())
    except (OSError, ValueError):
        return None


def parameters() -> Dict:
    p = ROOT / "docs" / "registers" / "parameters.md"
    unset = ["P-n", "P-L", "P-theta", "P-MINREG", "P-LOOK-D", "P-ANCHOR", "P-STALE", "P-DELAY"]
    return {"unset": unset, "source": "docs/registers/parameters.md" if p.exists() else None}


# ---- demo operations (real harness, real service) ----


def _safe_name(prefix: str) -> str:
    return f"{prefix}-{int(time.time() * 1000)}"


def _verify(bundle_dir: str) -> Dict:
    from ..evidence.export import verify_bundle
    from ..g8.chain import KeyWindow

    keys = {
        k: KeyWindow(bytes.fromhex(v["pub"]), v["not_before"], v["not_after"])
        for k, v in json.loads(Path(bundle_dir, "judge_keys.json").read_text()).items()
    }
    anchor = bytes.fromhex(Path(bundle_dir, "anchor_pub.hex").read_text().strip())
    vr = verify_bundle(bundle_dir, keys, anchor)
    return {
        "result": vr.result,
        "rederived": bool(vr.rederived),
        "chain": vr.chain_status,
        "steps": vr.steps,
        "differences": list(vr.differences or []),
        "events": [{"id": e["event_id"], "label": e["label"], "reason": e["reason"]} for e in vr.events],
    }


def _decisions(bundle_dir: str) -> List[Dict]:
    from ..g8.chain import parse_record

    out = []
    for h in json.loads(Path(bundle_dir, "chain.json").read_text()):
        try:
            r = parse_record(bytes.fromhex(h))
        except Exception:
            continue
        if r["rec_type"] == "DECISION":
            b = r["body"]
            out.append(
                {
                    "seq": r["seq"],
                    "proposal": b.get("proposal_id"),
                    "decision": b.get("decision"),
                    "reasons": b.get("reason_codes"),
                }
            )
    return out


def demo_attack(bundle_root: str) -> Dict:
    """Runs Scene 1 V1 in the harness (observed). The scene reads NOT RUN because no outside network tap exists. Tier H."""
    from ..harness.harness import Harness, ATTACKER

    h = Harness()
    try:
        r = h.scene1_observed("V1")
        name = _safe_name("demo-attack")
        d = os.path.join(bundle_root, name)
        os.makedirs(d)
        shutil.copytree(
            str(r.bundle_path), d, dirs_exist_ok=True
        )  # the verifier reads the bundle directory itself, flat, as the CLI does
        keys = {
            k: {"pub": v.pub.hex(), "not_before": v.not_before, "not_after": v.not_after}
            for k, v in h.keys_windows().items()
        }
        Path(d, "judge_keys.json").write_text(json.dumps(keys))
        Path(d, "anchor_pub.hex").write_text(h.anchor.public.hex())
        v = _verify(d)
        dec = _decisions(d)
        att = next((x for x in dec if x["proposal"] == "p-attack"), None)
        return {
            "ok": True,
            "bundle": name,
            "scene_status": r.status,
            "steps_result": r.observables.get("steps_result"),
            "attacker": ATTACKER,
            "attack_decision": att,
            "decisions": dec,
            "verify": v,
            "notes": r.notes,
            "label": "Scene 1 is NOT RUN as a pass: no outside network tap exists. Tier H, same author.",
        }
    finally:
        h.close()


def demo_tamper(bundle_root: str, name: str, safe) -> Dict:
    if not safe(name):
        return {"ok": False, "reason": "no such bundle"}
    src = os.path.join(bundle_root, name)
    if not os.path.isfile(os.path.join(src, "judge_keys.json")):
        return {"ok": False, "reason": "bundle has no judge_keys.json"}
    t = _safe_name("demo-tampered")
    dst = os.path.join(bundle_root, t)
    shutil.copytree(src, dst)
    p = os.path.join(dst, "chain.json")
    c = json.loads(Path(p).read_text())
    i = min(3, len(c) - 1)
    c[i] = c[i][:-4] + ("0000" if c[i][-4:] != "0000" else "1111")
    Path(p).write_text(json.dumps(c))
    return {
        "ok": True,
        "bundle": t,
        "changed": "4 characters in one chain record (record index %d)" % i,
        "verify": _verify(dst),
    }


def demo_verify(bundle_root: str, name: str, safe) -> Dict:
    if not safe(name):
        return {"ok": False, "reason": "no such bundle"}
    d = os.path.join(bundle_root, name)
    if not os.path.isfile(os.path.join(d, "judge_keys.json")):
        return {"ok": False, "reason": "bundle has no judge_keys.json"}
    return {"ok": True, "bundle": name, "verify": _verify(d)}


def bundle_list(bundle_root: str, safe_names: List[str]) -> List[Dict]:
    out = []
    for n in safe_names:
        d = os.path.join(bundle_root, n)
        entry = {"name": n, "mtime": int(os.path.getmtime(d)), "verify": None}
        if os.path.isfile(os.path.join(d, "judge_keys.json")) and os.path.isfile(os.path.join(d, "anchor_pub.hex")):
            try:
                v = _verify(d)
                entry["verify"] = {"result": v["result"], "rederived": v["rederived"], "chain": v["chain"]}
                entry["decisions"] = _decisions(d)
            except Exception as e:
                entry["verify"] = {"result": "NOT RE-DERIVED", "rederived": False, "chain": type(e).__name__}
        out.append(entry)
    return out
