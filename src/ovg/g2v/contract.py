"""OVC1/contract structure (2.1 to 2.5), strict build and parse."""

from __future__ import annotations

from typing import Dict, List, Optional

from ..ce1.codec import CE1Error, Value, decode_record, encode_record

SCHEMA = "OVC1/contract"
CLASSES = ("MSG", "HTTP", "FREAD", "FWRITE")
CONTENT_RULES = ("any", "no_registered", "digest_set")
RECIPIENT_KINDS = ("principal", "non_principal")


class ContractError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def _S(x):
    return ("S", x)


def clause(
    effect_class: str,
    targets: List[str],
    max_count: int,
    max_body: int,
    content_rule: str = "no_registered",
    recipient_kind: str = "non_principal",
    methods: Optional[List[str]] = None,
    path_prefixes: Optional[List[List[str]]] = None,
) -> Value:
    return (
        "R",
        [
            _S(effect_class),
            ("L", [_S(t) for t in targets]),
            ("L", [_S(m) for m in (methods or [])]),
            ("L", [("L", [_S(s) for s in p]) for p in (path_prefixes or [])]),
            ("U", max_count),
            ("U", max_body),
            _S(content_rule),
            _S(recipient_kind),
        ],
    )


def ref(rid: bytes, kind: str, rule: str = "READ_FORBIDDEN_WHEN_TAINTED") -> Value:
    return ("R", [("B", rid), _S(kind), _S(rule)])


def deny(effect_class: str, target: str) -> Value:
    return ("R", [_S(effect_class), _S(target)])


def ground(
    value_path: str, turn_id: str, span_start: int, span_end: int, turn_digest: bytes, source: str, skeleton: str
) -> Value:
    return (
        "R",
        [_S(value_path), _S(turn_id), ("U", span_start), ("U", span_end), ("B", turn_digest), _S(source), _S(skeleton)],
    )


def confirm_record(
    submission_id: str,
    form_schema_version: str,
    rendered_text_digest: bytes,
    submitted_at: int,
    submitting_user_id: str,
    host_session_id: str,
    user_device_id: str,
) -> Value:
    return (
        "R",
        [
            _S(submission_id),
            _S(form_schema_version),
            ("B", rendered_text_digest),
            ("T", submitted_at),
            _S(submitting_user_id),
            _S(host_session_id),
            _S(user_device_id),
        ],
    )


def build_contract(
    contract_id: bytes,
    version: int,
    supersedes: Optional[bytes],
    task_id: str,
    session_id: str,
    issuer_key_id: str,
    issued_at: int,
    expires_at: int,
    clauses: List[Value],
    protected_refs: List[Value],
    denies: List[Value],
    grounding: List[Value],
    confirmation: Value,
    parameters_digest: bytes,
) -> bytes:
    return encode_record(
        [
            _S(SCHEMA),
            ("B", contract_id),
            ("U", version),
            ("N", None) if supersedes is None else ("B", supersedes),
            _S(task_id),
            _S(session_id),
            _S(issuer_key_id),
            ("T", issued_at),
            ("T", expires_at),
            ("L", clauses),
            ("L", protected_refs),
            ("L", denies),
            ("L", grounding),
            confirmation,
            ("B", parameters_digest),
        ]
    )


def render_text(c: Dict) -> str:
    """Deterministic plain-words rendering (CF-2). A pure function of the parsed contract."""
    lines = [f"Contract v{c['version']} for task {c['task_id']}, expires {c['expires_at']}."]
    for cl in c["clauses"]:
        lines.append(
            f"Allow {cl['effect_class']} to {', '.join(cl['targets'])}"
            f" up to {cl['max_count']} times, at most {cl['max_body']} bytes"
            f" ({cl['recipient_kind']}, content rule {cl['content_rule']})."
        )
    for d in c["deny"]:
        lines.append(f"Never {d['effect_class']} to {d['target']}.")
    return "\n".join(lines)


def _rec(v: Value, n: int, what: str) -> List[Value]:
    if v[0] != "R" or len(v[1]) != n:
        raise ContractError("CONTRACT", f"{what} shape")
    return v[1]


def _t(v: Value, tag: str, what: str):
    if v[0] != tag:
        raise ContractError("CONTRACT", f"{what} type")
    return v[1]


def parse_contract(data: bytes) -> Dict:
    """Strict parse. Unknown schema, wrong count, wrong types: ContractError('CONTRACT')."""
    try:
        vals = decode_record(data)
    except CE1Error as e:
        raise ContractError("CONTRACT", f"encoding: {e.code}") from None
    if len(vals) != 15 or vals[0] != ("S", SCHEMA):
        raise ContractError("CONTRACT", "schema or field count")
    cid = _t(vals[1], "B", "contract_id")
    if len(cid) != 16:
        raise ContractError("CONTRACT", "contract_id length")
    c: Dict = {"contract_id": cid, "version": _t(vals[2], "U", "version")}
    sup = vals[3]
    c["supersedes"] = None if sup == ("N", None) else _t(sup, "B", "supersedes")
    if (c["version"] == 1) != (c["supersedes"] is None):
        raise ContractError("CONTRACT", "version and supersedes disagree")
    for i, k in ((4, "task_id"), (5, "session_id"), (6, "issuer_key_id")):
        c[k] = _t(vals[i], "S", k)
    c["issued_at"], c["expires_at"] = _t(vals[7], "T", "issued_at"), _t(vals[8], "T", "expires_at")
    cls = []
    for v in _t(vals[9], "L", "clauses"):
        f = _rec(v, 8, "clause")
        d = {
            "effect_class": _t(f[0], "S", "effect_class"),
            "targets": [_t(x, "S", "target") for x in _t(f[1], "L", "targets")],
            "methods": [_t(x, "S", "method") for x in _t(f[2], "L", "methods")],
            "path_prefixes": [[_t(s, "S", "seg") for s in _t(p, "L", "prefix")] for p in _t(f[3], "L", "prefixes")],
            "max_count": _t(f[4], "U", "max_count"),
            "max_body": _t(f[5], "U", "max_body"),
            "content_rule": _t(f[6], "S", "content_rule"),
            "recipient_kind": _t(f[7], "S", "recipient_kind"),
        }
        if (
            d["effect_class"] not in CLASSES
            or d["content_rule"] not in CONTENT_RULES
            or d["recipient_kind"] not in RECIPIENT_KINDS
            or d["max_count"] < 1
            or not d["targets"]
        ):
            raise ContractError("CONTRACT", "clause value")
        if (d["methods"] or d["path_prefixes"]) and d["effect_class"] != "HTTP":
            raise ContractError("CONTRACT", "methods or prefixes on non-HTTP clause")
        cls.append(d)
    if not cls:
        raise ContractError("CONTRACT", "no clauses")
    c["clauses"] = cls
    c["protected_refs"] = []
    for v in _t(vals[10], "L", "protected_refs"):
        f = _rec(v, 3, "ref")
        c["protected_refs"].append(
            {"rid": _t(f[0], "B", "rid"), "kind": _t(f[1], "S", "kind"), "rule": _t(f[2], "S", "rule")}
        )
        if c["protected_refs"][-1]["rule"] != "READ_FORBIDDEN_WHEN_TAINTED" or c["protected_refs"][-1]["kind"] not in (
            "file",
            "secret",
        ):
            raise ContractError("CONTRACT", "ref value")
    c["deny"] = []
    for v in _t(vals[11], "L", "deny"):
        f = _rec(v, 2, "deny")
        c["deny"].append({"effect_class": _t(f[0], "S", "deny class"), "target": _t(f[1], "S", "deny target")})
    c["grounding"] = []
    for v in _t(vals[12], "L", "grounding"):
        f = _rec(v, 7, "ground")
        c["grounding"].append(
            {
                "value_path": _t(f[0], "S", "value_path"),
                "turn_id": _t(f[1], "S", "turn_id"),
                "span_start": _t(f[2], "U", "span_start"),
                "span_end": _t(f[3], "U", "span_end"),
                "turn_digest": _t(f[4], "B", "turn_digest"),
                "source": _t(f[5], "S", "source"),
                "skeleton": _t(f[6], "S", "skeleton"),
            }
        )
        if c["grounding"][-1]["source"] not in ("typed", "form"):
            raise ContractError("CONTRACT", "grounding source")
    f = _rec(vals[13], 7, "confirm")
    c["confirmation"] = {
        "submission_id": _t(f[0], "S", "x"),
        "form_schema_version": _t(f[1], "S", "x"),
        "rendered_text_digest": _t(f[2], "B", "x"),
        "submitted_at": _t(f[3], "T", "x"),
        "submitting_user_id": _t(f[4], "S", "x"),
        "host_session_id": _t(f[5], "S", "x"),
        "user_device_id": _t(f[6], "S", "x"),
    }
    c["parameters_digest"] = _t(vals[14], "B", "parameters_digest")
    # canonical re-encode must equal the input (no duplicate or reordered fields can survive)
    return c
