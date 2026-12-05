"""Executors (part 8). Each holds one capability. They run canonical bytes only and add nothing.

Result statuses: COMMITTED, NOT_EXECUTED (code, before the first externally visible act), UNKNOWN (after it).
A raised exception after the boundary is treated by G7 as UNKNOWN.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

from ..g5.token import effect_digest

CODES = (
    "DIGEST",
    "OVERWRITE_REFUSED",
    "CANNOT_EXACT",
    "PROTECTED",
    "EXCLUDED",
    "SYMLINK",
    "RACE",
    "SIZE",
    "RESOLVE",
    "NONPUBLIC",
    "TLS",
    "REDIRECT",
    "TIMEOUT",
    "ADAPTER",
    "IO",
)


@dataclass
class ExecOrder:
    order_id: bytes
    token_id: bytes
    reservation_seq: int
    boundary_seq: int
    canonical: bytes
    effect_digest: bytes
    resource_hint: tuple = ("no", None, None)
    attachments: Dict[str, bytes] = field(default_factory=dict)  # MSG: digest hex -> bytes supplied by G7


@dataclass
class Result:
    status: str
    code: str = ""
    detail: Dict = field(default_factory=dict)


def not_executed(code: str, **d) -> Result:
    assert code in CODES, code
    return Result("NOT_EXECUTED", code, d)


class Executor:
    """Base: X-1 (needs a boundary seq), X-2 (digest check)."""

    effect_class = ""

    def __init__(self):
        self.fault: Optional[Callable[[str], None]] = None  # test hook: raise at a named step to simulate a crash
        self.seen_orders: Dict[bytes, Result] = {}

    def _step(self, name: str) -> None:
        if self.fault:
            self.fault(name)

    def run(self, order: ExecOrder) -> Result:
        # T-TOK-16: a duplicate order returns the stored result and never acts twice
        if order.order_id in self.seen_orders:
            return self.seen_orders[order.order_id]
        if not order.boundary_seq:
            return not_executed("DIGEST", why="no boundary")
        if effect_digest(order.canonical) != order.effect_digest:
            return not_executed("DIGEST")
        res = self._run(order)
        self.seen_orders[order.order_id] = res
        return res

    def _run(self, order: ExecOrder) -> Result:
        raise NotImplementedError


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()
