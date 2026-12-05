"""G3b canonicaliser: the single parser. ACCEPT(canonical bytes) or REFUSE(code)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..ce1.codec import CE1Error, decode_record
from .common import Budget, Config, Refuse, RootProfile  # noqa: F401 (re-exported)
from . import msg as _msg, http as _http
from .fread import canonicalise_fread, canonicalise_fwrite

CLASSES = ("MSG", "HTTP", "FREAD", "FWRITE")


@dataclass
class Result:
    accepted: bool
    canonical: Optional[bytes] = None
    code: Optional[str] = None
    detail: str = ""


def _size(x, depth=0) -> int:
    if depth > 8:
        raise Refuse("RESOURCE", "nesting too deep")
    if isinstance(x, (str, bytes, bytearray)):
        return len(x)
    if isinstance(x, dict):
        return sum(_size(k, depth + 1) + _size(v, depth + 1) for k, v in x.items())
    if isinstance(x, (list, tuple)):
        return sum(_size(v, depth + 1) for v in x)
    return 8


def canonicalise(effect_class, proposal, cfg: Config, ip_allow: tuple = ()) -> Result:
    """Totality: always returns a Result, never raises (1.1 rule 4)."""
    try:
        if effect_class not in CLASSES:
            raise Refuse("CLASS", "unsupported effect class")
        if not isinstance(proposal, dict):
            raise Refuse("TYPE", "proposal is not a record")
        if _size(proposal) > cfg.budget_bytes:
            raise Refuse("RESOURCE", "input exceeds byte budget")
        b = Budget(cfg)
        if effect_class == "MSG":
            out = _msg.canonicalise(proposal, cfg, b)
        elif effect_class == "HTTP":
            out = _http.canonicalise(proposal, cfg, b, ip_allow)
        elif effect_class == "FREAD":
            out = canonicalise_fread(proposal, cfg, b)
        else:
            out = canonicalise_fwrite(proposal, cfg, b)
        return Result(True, canonical=out)
    except Refuse as r:
        return Result(False, code=r.code, detail=r.detail)
    except CE1Error as e:
        return Result(
            False, code=e.code if e.code in ("ENC", "NFC", "CTRL", "TYPE", "LEN", "FIELD") else "ENC", detail=e.detail
        )
    except RecursionError:
        return Result(False, code="RESOURCE", detail="recursion")
    except MemoryError:
        return Result(False, code="RESOURCE", detail="memory")
    except Exception as e:  # totality: never throws past the boundary
        return Result(False, code="SYN", detail="internal: " + type(e).__name__)


def to_proposal(canonical: bytes) -> tuple:
    """print(parse(x)) inverse: rebuild an input proposal from canonical bytes.

    Used for parse-print-parse (1.1 rule 3): canonicalise(to_proposal(c)) must equal c.
    """
    vals = decode_record(canonical)
    schema = vals[0][1]
    rest = [v[1] for v in vals[1:]]
    if schema == "OVC1/effect.msg":
        ch, rcp, subj, body, _bd, atts, rr = rest
        p = {"channel": ch, "recipient": rcp, "body": body}
        if subj is not None:
            p["subject"] = subj
        if rr is not None:
            p["reply_ref"] = rr
        if atts:
            p["attachments"] = [
                {"root": a[0][1], "segments": [s[1] for s in a[1][1]], "content_digest": a[2][1]}
                for a in (x[1] for x in atts)
            ]
        return "MSG", p
    if schema == "OVC1/effect.http":
        method, scheme, host, port, path, query, hdrs, body, _bd = rest
        q = "&".join(k[1][0][1] + "=" + k[1][1][1] for k in query)
        url = "https://" + host + (":%d" % port if port != 443 else "") + path + ("?" + q if query else "")
        p = {"method": method, "url": url, "headers": [[h[1][0][1], h[1][1][1]] for h in hdrs]}
        if body:
            p["body"] = body
        return "HTTP", p
    if schema == "OVC1/effect.fread":
        root, segs, mb, hint = rest
        rid = hint[1][1]
        return "FREAD", {
            "root": root,
            "segments": [s[1] for s in segs],
            "max_bytes": mb,
            "resource_hint": {"registered": hint[0][1], "rid": rid},
        }
    if schema == "OVC1/effect.fwrite":
        root, segs, mode, content, _cd, _ea = rest
        return "FWRITE", {"root": root, "segments": [s[1] for s in segs], "mode": mode, "content": content}
    raise CE1Error("FIELD", "unknown schema")
