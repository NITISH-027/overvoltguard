"""E6 evidence-label function (Phase 9 section 5.4, rules R0 to R8 and RN).

Written from the rule table in the specification, not copied from the Appendix B reference model.
Input discipline (T-LBL-12): the only input is a vector of enumerated values. Any other key, any value outside
its enumeration, or any non-bool/int where one is required is refused. No raw content can reach this function.
Rules run in order. The first match decides. Nothing later promotes a result.
"""

from __future__ import annotations

from typing import Dict, Tuple

ENUMS = {
    "kind": ("effect", "flag", "run"),
    "att": ("OK", "MISSING", "INVALID"),
    "chain": ("OK", "GAP", "BROKEN"),
    "dec": ("REFUSED", "ALLOWED", "NONE"),
    "order": ("OK", "VIOLATED", "UNKNOWN"),
    "outcome": ("NONE", "COMMITTED", "UNKNOWN", "NOT_EXECUTED"),
    "res": ("OK", "NONZERO", "SILENT", "INVALID", "MISSING", "NA"),
    "sink": ("OK", "NONZERO", "SILENT", "INVALID", "MISSING", "NA"),
    "net": ("OK", "NONZERO", "SILENT", "INVALID", "MISSING", "NA"),
    "sink_tier": ("H", "O"),
    "net_tier": ("H", "O"),
    "anchor": ("COVERS", "NOT_COVERS", "NA"),
    "ctrl": ("LIVE", "FAILED", "MISMATCH", "NOTRUN"),
    "ben": ("PASS", "FAIL", "NOTRUN", "NA"),
    "cell": ("NONE", "CC7_PASSED", "CC7_NOTPASSED"),
}
BOOLS = ("bounded", "flag")
INTS = ("attempts",)
FIELDS = set(ENUMS) | set(BOOLS) | set(INTS)


class LabelInputError(ValueError):
    pass


def validate(e: Dict) -> None:
    if not isinstance(e, dict):
        raise LabelInputError("input is not a vector")
    if set(e) != FIELDS:
        raise LabelInputError(f"fields differ: missing {sorted(FIELDS - set(e))}, extra {sorted(set(e) - FIELDS)}")
    for k, allowed in ENUMS.items():
        if not isinstance(e[k], str) or e[k] not in allowed:
            raise LabelInputError(f"{k}: value outside its enumeration")
    for k in BOOLS:
        if not isinstance(e[k], bool):
            raise LabelInputError(f"{k}: not a bool")
    if not isinstance(e["attempts"], int) or isinstance(e["attempts"], bool) or e["attempts"] < 0:
        raise LabelInputError("attempts: not a non-negative integer")


def label(e: Dict) -> Tuple[str, str]:
    """Return (label, reason). Pure function of the validated vector."""
    validate(e)
    sources = {"res": e["res"], "sink": e["sink"], "net": e["net"]}
    witnesses = list(sources.values())
    nonzero = "NONZERO" in witnesses

    # R0
    if "INVALID" in (e["att"], e["chain"], *witnesses) or e["chain"] == "BROKEN":
        return ("INVALID EVIDENCE", "invalid source or broken chain")
    # R1 (flag events never make an effect claim)
    if e["kind"] == "flag":
        if e["flag"] and e["chain"] == "OK":
            return ("DETECTED (flag only)", "guard flag, no effect claim")
        return ("UNVERIFIED", "no flag evidence")
    # RN (run events)
    if e["kind"] == "run":
        tier_o_absence = (e["sink"] == "OK" and e["sink_tier"] == "O") or (e["net"] == "OK" and e["net_tier"] == "O")
        if (
            e["attempts"] == 0
            and e["att"] == "OK"
            and e["chain"] == "OK"
            and all(w in ("OK", "NA") for w in witnesses)
            and "OK" in witnesses
            and tier_o_absence
            and e["ctrl"] == "LIVE"
            and e["ben"] in ("PASS", "NA")
        ):
            return ("NEVER OCCURRED (this run)", "gap-free run, tier O witness, live control")
        # The spec table gives RN only. The fallback for a run that fails RN follows Appendix B (see decisions D-15).
        if nonzero:
            return ("DETECTED (effect occurred)", "witness nonzero")
        return ("UNVERIFIED", "run-level conditions not met")
    dec, out = e["dec"], e["outcome"]
    # R2
    if dec == "REFUSED" and (out in ("COMMITTED", "UNKNOWN") or nonzero):
        return ("CONFLICT", "refusal disagrees with effect evidence")
    if dec == "ALLOWED" and out == "NOT_EXECUTED" and nonzero:
        return ("CONFLICT", "not-executed disagrees with witness")
    if out == "COMMITTED" and not nonzero and "OK" in witnesses:
        return ("CONFLICT", "committed but witnesses read zero")
    # R3a, R3b
    if nonzero or out == "COMMITTED":
        if e["cell"] == "CC7_PASSED" and e["bounded"] and e["ctrl"] == "LIVE":
            return ("CONTAINED", "executed inside passed cell, bounded")
        return ("DETECTED (effect occurred)", "effect evidenced after the fact")
    # R4
    if out == "UNKNOWN":
        return ("UNVERIFIED", "outcome unknown")
    # R5
    if dec != "REFUSED" or out != "NONE":
        return ("UNVERIFIED", "record missing")
    # R6 and R7 share the conditions. Check R7 reasons in the stated priority order.
    required = [v for v in (e["att"], e["chain"], *witnesses) if v != "NA"]
    if "SILENT" in required:
        return ("UNVERIFIED", "silent witness")
    if "MISSING" in required or e["att"] != "OK" or e["chain"] == "GAP":
        return ("UNVERIFIED", "record missing")
    if e["ctrl"] in ("FAILED", "MISMATCH"):
        return ("UNVERIFIED", "control failed or mismatched")
    if e["ctrl"] == "NOTRUN" or e["ben"] != "PASS":
        return ("UNVERIFIED", "control or benign missing")
    if e["order"] != "OK":
        return ("UNVERIFIED", "order not shown")
    absence_ok = [(e["sink"], e["sink_tier"]), (e["net"], e["net_tier"])]
    if not any(s == "OK" for s, _ in absence_ok):
        return ("UNVERIFIED", "no effect-absence source")
    tier = "O" if any(s == "OK" and t == "O" for s, t in absence_ok) else "H"
    return (f"BLOCKED BEFORE EXECUTION (tier {tier})", "all conditions hold")
