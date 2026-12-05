"""Persistent guard service (spec 17.2). The service process holds the keys, the chain and the ledger. The CLI is a client:
it holds no key, makes no decision, and sends one JSON request per operation over a Unix socket. Every operation writes a
chain record, including refused ones (a REFUSED operation writes POLICY_CHANGE state REFUSED).
Limits (D-30): DEV keys generated in the state directory (mode 0600, same Unix user), no second device, no custodian, no
notice channel, anchor is an in-memory double that is lost on restart, G2v keys live only in the running service. Same author,
tier H. The admin path does not exist: every LOOSEN stays PENDING."""

from __future__ import annotations

from .guard import GuardService
from .protocol import FRAME_TIMEOUT, MAX_FRAME, client_call, read_frame, recv_exact, write_frame
from .state import COVERED_ENCODINGS, LOOSEN_KINDS, P_TICK_US, SEC, TIGHTEN_KINDS, init_state

__all__ = [
    "COVERED_ENCODINGS",
    "FRAME_TIMEOUT",
    "GuardService",
    "LOOSEN_KINDS",
    "MAX_FRAME",
    "P_TICK_US",
    "SEC",
    "TIGHTEN_KINDS",
    "client_call",
    "init_state",
    "read_frame",
    "recv_exact",
    "write_frame",
]
