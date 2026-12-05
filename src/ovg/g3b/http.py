"""HTTP grammar (Phase 9, 1.4): canonical record OVC1/effect.http.

Input is a dict: method, url (string), headers (list of [name, value]), body.
One strict manual parse. No library URL parser is used for the decision.
"""

from __future__ import annotations

from typing import List

from ..ce1.codec import H, Value, encode_record
from .common import (
    Budget,
    Config,
    Refuse,
    ascii_only,
    canonical_percent,
    check_body_bytes,
    check_destination_string,
    check_dot_segments,
    check_no_extra_fields,
    is_ip_literal,
    parse_domain,
    parse_ipv4,
)

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade"}
OVERRIDE_HEADERS = {"x-http-method-override", "x-method-override", "x-http-method"}


def _split_query(q: str) -> List[Value]:
    out: List[Value] = []
    if q == "":
        return out
    for pair in q.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
        else:
            k, v = pair, ""
        out.append(
            ("R", [("S", canonical_percent(k, False, "query key")), ("S", canonical_percent(v, False, "query value"))])
        )
    return out


def canonicalise(proposal: dict, cfg: Config, budget: Budget, ip_allow: tuple = ()) -> bytes:
    check_no_extra_fields(proposal, {"method", "url", "headers", "body"})
    for req in ("method", "url"):
        if req not in proposal:
            raise Refuse("FIELD", f"missing {req}")
    method = proposal["method"]
    if not isinstance(method, str):
        raise Refuse("TYPE", "method")
    method = method.upper()  # N6
    if method not in METHODS:
        raise Refuse("SYN", "method not supported")
    url = proposal["url"]
    if not isinstance(url, str):
        raise Refuse("TYPE", "url")
    if len(url) > cfg.len_url:
        raise Refuse("LEN", "url too long")
    check_destination_string(url, "url")
    if "\\" in url:
        raise Refuse("AMB", "backslash in URL")  # AMB-H3
    if " " in url:
        raise Refuse("SYN", "space in URL")
    if "#" in url:
        raise Refuse("SYN", "fragment")  # U-4
    ascii_only(url, "SYN", "url")
    if url.startswith("//") or "://" not in url:
        raise Refuse("AMB", "relative or scheme-relative URL")  # AMB-H7
    scheme, rest = url.split("://", 1)
    scheme = scheme.lower()  # N1
    if scheme != "https":
        raise Refuse("SYN", "only https in v1")
    # authority ends at the first / or ?
    cut = len(rest)
    for ch in "/?":
        i = rest.find(ch)
        if i != -1:
            cut = min(cut, i)
    authority, tail = rest[:cut], rest[cut:]
    if authority == "":
        raise Refuse("SYN", "empty authority")
    if "@" in authority:
        raise Refuse("AMB", "userinfo in authority")  # AMB-H2
    if authority.startswith("["):
        raise Refuse("SYN", "IPv6 literal refused in v1")
    if ":" in authority:
        host, port_s = authority.rsplit(":", 1)
        if not port_s.isdigit() or (len(port_s) > 1 and port_s.startswith("0")):
            raise Refuse("AMB", "bad port")  # AMB-H9
        port = int(port_s)
        if not 1 <= port <= 65535:
            raise Refuse("AMB", "port out of range")
    else:
        host, port = authority, 443
    # N2: an explicit default port is dropped, encoded as 443 either way
    if host == "" or host.endswith("."):
        raise Refuse("AMB", "empty host or trailing dot")  # AMB-H1
    if "_" in host:
        raise Refuse("AMB", "underscore in host")
    if is_ip_literal(host):
        host = parse_ipv4(host)
        if host not in ip_allow:
            raise Refuse("UNREG", "IPv4 host not listed by the contract")
    else:
        if any(not (c.isascii() and (c.isalnum() or c in ".-")) for c in host):
            raise Refuse("SYN", "bad host character")
        if host.split(".")[-1].isdigit():
            raise Refuse("AMB", "numeric-looking host")  # AMB-H1
        if any(lab.lower().startswith("xn--") for lab in host.split(".")) is False and not host.isascii():
            raise Refuse("SYN", "IDN U-label")  # AMB-H10
        host = parse_domain(host, "host")
    budget.check()
    if tail == "":
        path_raw, query_raw = "/", ""
    else:
        if "?" in tail:
            path_raw, query_raw = tail.split("?", 1)
        else:
            path_raw, query_raw = tail, ""
        if path_raw == "":
            path_raw = "/"
    if not path_raw.startswith("/"):
        raise Refuse("SYN", "path must start with /")
    path = canonical_percent(path_raw, True, "path")
    check_dot_segments(path) if path != "/" else None
    # dot segments in %2E form: canonical_percent decodes unreserved '.' so the check above sees them
    query = _split_query(query_raw)

    hdrs_in = proposal.get("headers", [])
    if not isinstance(hdrs_in, list):
        raise Refuse("TYPE", "headers")
    seen = set()
    hdrs: List[Value] = []
    for h in hdrs_in:
        if not isinstance(h, (list, tuple)) or len(h) != 2:
            raise Refuse("FIELD", "header needs [name, value]")
        n, v = h
        if not isinstance(n, str) or not isinstance(v, str):
            raise Refuse("TYPE", "header name or value")
        n = n.lower()
        if n in OVERRIDE_HEADERS:
            raise Refuse("AMB", "method override header")  # AMB-H6
        if n in FORBIDDEN_HEADERS or n.startswith("proxy-"):
            raise Refuse("FIELD", "header set by the executor")
        if n in seen:
            raise Refuse("DUP", "duplicate header")  # AMB-H5
        seen.add(n)
        if n not in cfg.hdr_allowlist:
            raise Refuse("FIELD", "header not on the allowlist")
        if any(ord(c) < 0x20 or ord(c) > 0x7E for c in v):
            raise Refuse("CTRL", "header value not printable ASCII")
        hdrs.append(("R", [("S", n), ("S", v)]))

    body = proposal.get("body")
    if method in ("GET", "HEAD"):
        if body not in (None, b""):
            raise Refuse("FIELD", "body on GET or HEAD")
        body = b""
    else:
        if body is None:
            body = b""
        if isinstance(body, str):
            raise Refuse("TYPE", "body must be bytes")
        check_body_bytes(body, cfg.len_hbody)
    return encode_record(
        [
            ("S", "OVC1/effect.http"),
            ("S", method),
            ("S", "https"),
            ("S", host),
            ("U", port),
            ("S", path),
            ("L", query),
            ("L", hdrs),
            ("B", bytes(body)),
            ("B", H("OVC1-EFFECT", bytes(body))),
        ]
    )
