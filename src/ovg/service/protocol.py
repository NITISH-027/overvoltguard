"""The socket protocol of the guard service: length-prefixed JSON frames, exact reads, one client call."""

from __future__ import annotations

import json
import socket
import struct
from typing import Dict


MAX_FRAME = (
    1 << 20
)  # DEV-DEFAULT: 1 MiB per request or reply. Not tuned and not a guarantee. A larger frame is refused before it is read.
FRAME_TIMEOUT = 30  # DEV-DEFAULT seconds for one connection, the same value the client already used


def recv_exact(sock, size: int) -> bytes:
    """A socket is a byte stream: one recv may return fewer bytes than asked. Read until size bytes arrived or the peer closed."""
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("incomplete message")
        data.extend(chunk)
    return bytes(data)


def read_frame(sock) -> bytes:
    n = struct.unpack(">I", recv_exact(sock, 4))[0]
    if n > MAX_FRAME:
        raise ValueError("FRAME_TOO_LARGE")
    return recv_exact(sock, n)


def write_frame(sock, body: bytes) -> None:
    sock.sendall(struct.pack(">I", len(body)) + body)


def client_call(sock_path: str, op: str, args: Dict) -> Dict:
    """The CLI side. No key, no decision."""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(sock_path)
    try:
        write_frame(s, json.dumps({"op": op, "args": args}).encode())
        return json.loads(read_frame(s))
    finally:
        s.close()
