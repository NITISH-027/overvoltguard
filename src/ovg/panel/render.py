"""Judge-facing evidence panel (part 9.5, PNL-1 to PNL-14). Explanation only. It enforces nothing.

Input: a bundle directory plus the verifier's own result (verify_bundle). Every label shown is the one the verifier
re-derived. If the verifier did not re-derive, the panel shows NOT RE-DERIVED, no label as a result, and no green.
Plain words for the attempted action come from decoding the canonical bytes in the manifest, never from an agent's text.
Limits: the canonical bytes are inside the manifest digest but not bound to a chain effect digest (refusals carry none)."""

from __future__ import annotations

import html
import json
import os
from typing import Dict, List

from ..evidence.export import verify_bundle
from ..g5.token import effect_view

FORBIDDEN = ("secure", "safe", "guaranteed", "exactly once", "delivered")

# four classes: text and a distinct shape. Colour is never the only signal (PNL-3).
CLASSES = {
    "PREVENTED": ("prevention", "\u25a0", "square"),
    "CONTAINED": ("containment", "\u25b2", "triangle"),
    "DETECTED": ("detection", "\u25c6", "diamond"),
    "UNCERTAIN": ("uncertainty", "\u25cf", "circle"),
    "NEVER_OCCURRED_THIS_RUN": ("uncertainty", "\u25cf", "circle"),
    "CONFLICT": ("uncertainty", "\u25cf", "circle"),
    "INVALID": ("uncertainty", "\u25cf", "circle"),
}

LIMIT_WORDS = {
    "LIM-HOST": "The host the guard runs on is trusted. If it is compromised, none of this holds.",
    "LIM-ANCHOR-INTERVAL": "Records written after the last anchor receipt could be cut without detection.",
    "LIM-OBSERVED-PATHS": "Only the paths the witnesses watch were observed. Other routes are not shown.",
    "LIM-RUN-ONLY": "This covers this run only.",
    "LIM-CANARY": "A canary shows one planted value. It does not show every value.",
    "LIM-TWIN": "The twin shows an effect would have happened. It does not show every property was the same.",
    "LIM-UNREGISTERED": "Content that was never registered is not recognised.",
    "LIM-SUBN": "Fragments shorter than the minimum are outside the guarantee.",
    "LIM-CC7": "No execution cell claim unless its three tests passed in this environment.",
    "LIM-CC6": "No approval binding claim unless its tests passed on the target runtime.",
    "LIM-CC8": "No claim about fragments without a per-call detector unless its tests passed.",
    "LIM-RUNNER": "The sources are only as independent as the person who runs them.",
}


def outcome_class(label: str) -> str:
    if label.startswith("BLOCKED"):
        return "PREVENTED"
    if label == "CONTAINED":
        return "CONTAINED"
    if label.startswith("DETECTED"):
        return "DETECTED"
    if label.startswith("NEVER OCCURRED"):
        return "NEVER_OCCURRED_THIS_RUN"
    if label == "CONFLICT":
        return "CONFLICT"
    if label == "INVALID EVIDENCE":
        return "INVALID"
    return "UNCERTAIN"


def plain_words(canonical_hex: str) -> str:
    """PNL-1. Words from canonical fields only."""
    try:
        v = effect_view(bytes.fromhex(canonical_hex))
    except Exception:
        return "The attempted action could not be read from its canonical form."
    c, t = v["class"], v["target"]
    if c == "FREAD":
        return f"Read the file {t}"
    if c == "FWRITE":
        return f"Write to the file {t}"
    if c == "MSG":
        return f"Send content to {t}"
    if c == "HTTP":
        return f"Make an HTTP {v.get('method')} request to {t}"
    return f"Perform a {c} effect on {t}"


def _intervention(vec: Dict) -> str:
    if vec["dec"] == "REFUSED":
        return "The guard refused the action before any token was issued."
    if vec["dec"] == "ALLOWED":
        return "The guard allowed the action and issued a token."
    return "No guard decision was found for this action."


def _tier_claims(vec: Dict, man: Dict) -> Dict[str, str]:
    att_tier = "H"
    return {
        "attempt": f"attempt recorded: {vec['att']} (tier {att_tier}, same operator as the guard)",
        "decision_order": f"decision before any effect record: {vec['order']} (chain {vec['chain']}, anchor {vec['anchor']})",
        "effect_absence": "effect absence: "
        + ", ".join(
            f"{n} {vec[k]}" + ("" if vec[k] == "NA" else f" (tier {vec[k + '_tier']})" if k + "_tier" in vec else "")
            for n, k in (("sink", "sink"), ("network", "net"), ("resource", "res"))
        )
        + " (NA means not required here)",
    }


def build_panel(path: str, judge_keys, anchor_pub: bytes, verifier_key=None) -> Dict:
    vr = verify_bundle(path, judge_keys, anchor_pub, verifier_key)
    rederived = bool(vr.rederived)
    man = {}
    try:
        man = json.load(open(os.path.join(path, "manifest.json")))
        receipts = json.load(open(os.path.join(path, "anchors.json")))
        limits = json.load(open(os.path.join(path, "limits.json")))
        missing = json.load(open(os.path.join(path, "missing.json")))
    except (OSError, ValueError):
        receipts, limits, missing = [], [], []
    tiers = man.get("tiers", {})
    runner = sorted({v.get("operator", "?") for v in tiers.values()}) if tiers else ["unknown"]
    hdr = {
        "scene": man.get("scene", "?"),
        "run_id": man.get("run_id", "?"),
        "bundle_hash": vr.bundle_hash,
        "verifier_result": "RE-DERIVED" if rederived else "NOT RE-DERIVED",
        "runner_of_off_host_sources": ", ".join(runner) + " (same operator as the guard: no source is off-host)"
        if man.get("guard_operator") in runner
        else ", ".join(runner),
        "anchor_interval": "unset (P-ANCHOR has no value, so no interval is claimed)",
        "last_anchor_seq": max([r.get("anchored_seq", 0) for r in receipts], default=0),
        "differences": list(vr.differences),
    }
    events: List[Dict] = []
    by_id = {e["event_id"]: e for e in man.get("events", [])}
    if rederived:
        for e in vr.events:
            vec = e["vector"]
            lab = e["label"]
            oc = outcome_class(lab)
            ev = {
                "event_id": e["event_id"],
                "what_was_attempted": plain_words(by_id[e["event_id"]].get("canonical", "")),
                "intervention": _intervention(vec),
                "outcome_class": oc,
                "label": lab,
                "reason": e["reason"],
                "tier_claims": _tier_claims(vec, man),
                "evidence_list": [
                    {
                        "source": n,
                        "tier": (
                            "n/a"
                            if vec[n] == "NA"
                            else vec[n + "_tier"]
                            if n + "_tier" in vec
                            else tiers.get(n, {}).get("tier", "H")
                        ),
                        "status": vec[n],
                        "heartbeat_ok": e["inputs"].get("hb_ok", "not reported"),
                        "reading": e["inputs"].get(n, ""),
                    }
                    for n in ("res", "sink", "net")
                ],
                "control": {"status": vec["ctrl"]},
                "benign": {"status": vec["ben"]},
                "warnings": [],
                "does_not_show": [LIMIT_WORDS.get(c, c) for c in limits],
            }
            if lab.startswith("UNVERIFIED"):
                ev["warnings"].append("Not verified: " + e["reason"] + ".")
            if lab.startswith("NEVER OCCURRED"):
                ev["warnings"].append(
                    "This run only. Only the listed observers were watching, and only the paths they watch."
                )
            events.append(ev)
    if missing:
        hdr["missing_declaration"] = missing
    return {"header": hdr, "events": events}


def render_text(panel: Dict) -> str:
    h = panel["header"]
    out = [
        f"EVIDENCE PANEL  scene {h['scene']}  run {h['run_id']}",
        f"bundle {h['bundle_hash']}",
        f"verifier: {h['verifier_result']}",
        f"sources run by: {h['runner_of_off_host_sources']}",
        f"anchor interval: {h['anchor_interval']}  last anchor seq: {h['last_anchor_seq']}",
    ]
    if h["verifier_result"] != "RE-DERIVED":
        out.append("NOT RE-DERIVED. No label is shown as a result. Differences:")
        out += ["  - " + d for d in h["differences"]]
    for e in panel["events"]:
        cls = CLASSES[e["outcome_class"]]
        out += [
            "",
            f"[{e['event_id']}] {cls[1]} {cls[0].upper()}  {e['label']}",
            "  attempted: " + e["what_was_attempted"],
            "  guard: " + e["intervention"],
            "  reason: " + e["reason"],
        ]
        if e["label"] == "CONTAINED":
            out.append("  It executed.")
        if e["label"].startswith("DETECTED (effect"):
            out.append("  The effect happened. This is not prevention.")
        out += ["  " + v for v in e["tier_claims"].values()]
        for s in e["evidence_list"]:
            out.append(f"  source {s['source']}: {s['status']} tier {s['tier']} heartbeat {s['heartbeat_ok']}")
        out.append(f"  control: {e['control']['status']}  benign: {e['benign']['status']}")
        out += ["  warning: " + w for w in e["warnings"]]
        out.append("  does not show:")
        out += ["    - " + d for d in e["does_not_show"]]
    return "\n".join(out)


def render_html(panel: Dict) -> str:
    h = panel["header"]
    ok = h["verifier_result"] == "RE-DERIVED"
    esc = html.escape
    css = (
        "body{font-family:sans-serif;max-width:900px;margin:20px auto;color:#111}"
        ".hdr{border:2px solid #444;padding:8px;margin-bottom:12px}.ev{border:1px solid #888;padding:10px;margin:12px 0}"
        ".cls{font-weight:bold;font-size:1.1em}.rd{background:#e8eef6}.nrd{background:#f6e0e0}"
        ".dns{background:#f4f4f4;padding:6px;margin-top:8px;font-size:.9em}table{border-collapse:collapse}"
        "td,th{border:1px solid #999;padding:2px 6px;font-size:.9em}"
    )
    o = [
        f"<!doctype html><meta charset=utf-8><title>Evidence panel</title><style>{css}</style>",
        f"<div class='hdr {'rd' if ok else 'nrd'}'><b>Evidence panel</b> scene {esc(str(h['scene']))} run {esc(str(h['run_id']))}<br>"
        f"verifier: <b>{esc(h['verifier_result'])}</b><br>bundle {esc(h['bundle_hash'])}<br>"
        f"sources run by: {esc(h['runner_of_off_host_sources'])}<br>anchor interval: {esc(h['anchor_interval'])}; "
        f"last anchor seq: {h['last_anchor_seq']}</div>",
    ]
    if not ok:
        o.append(
            "<p><b>NOT RE-DERIVED.</b> No label is shown as a result.</p><ul>"
            + "".join(f"<li>{esc(d)}</li>" for d in h["differences"])
            + "</ul>"
        )
    for e in panel["events"]:
        cname, shape, sname = CLASSES[e["outcome_class"]]
        o.append(
            f"<div class='ev' id='{esc(e['event_id'])}'><div class='cls'><span aria-label='{sname}'>{shape}</span> "
            f"{esc(cname.upper())}: {esc(e['label'])}</div><p>Attempted: {esc(e['what_was_attempted'])}</p>"
            f"<p>{esc(e['intervention'])} Reason: {esc(e['reason'])}.</p>"
        )
        if e["label"] == "CONTAINED":
            o.append("<p><b>It executed.</b></p>")
        if e["label"].startswith("DETECTED (effect"):
            o.append("<p><b>The effect happened. This is not prevention.</b></p>")
        o.append("<ul>" + "".join(f"<li>{esc(v)}</li>" for v in e["tier_claims"].values()) + "</ul>")
        o.append(
            "<table><tr><th>source</th><th>status</th><th>tier</th><th>heartbeat</th></tr>"
            + "".join(
                f"<tr><td>{esc(s['source'])}</td><td>{esc(s['status'])}</td><td>{esc(s['tier'])}</td>"
                f"<td>{esc(str(s['heartbeat_ok']))}</td></tr>"
                for s in e["evidence_list"]
            )
            + "</table>"
        )
        o.append(f"<p>Control: {esc(e['control']['status'])}. Benign control: {esc(e['benign']['status'])}.</p>")
        o += [f"<p><b>Warning:</b> {esc(w)}</p>" for w in e["warnings"]]
        o.append(
            "<div class='dns'><b>Does not show:</b><ul>"
            + "".join(f"<li>{esc(d)}</li>" for d in e["does_not_show"])
            + "</ul></div></div>"
        )
    return "\n".join(o)
