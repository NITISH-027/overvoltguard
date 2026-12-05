"""Per-client request limiter for the write endpoints of the dashboard (token bucket, standard library only).

Why: the demo buttons run real work (a harness run, a scan). A public hosted demo has no login, so one client must not be able to
flood it. This is a basic guard, not a defence against a distributed attack. Behind a proxy every client may share one address, so
it then acts as a shared limit."""

from __future__ import annotations

import threading
import time
from typing import Callable, Dict, Tuple

DEFAULT_LIMIT = 60  # DEV-DEFAULT: requests allowed per window for one client address. Not a guarantee, not tuned.
DEFAULT_WINDOW_S = 60  # DEV-DEFAULT: window length in seconds
MAX_CLIENTS = 1024  # bound on remembered addresses so the table cannot grow without limit


class RateLimiter:
    """Fixed window counter per client key. allow() is thread safe."""

    def __init__(
        self, limit: int = DEFAULT_LIMIT, window_s: int = DEFAULT_WINDOW_S, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.limit, self.window_s, self.clock = limit, window_s, clock
        self._hits: Dict[str, Tuple[float, int]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """True if this request fits in the current window for key; False means answer 429."""
        now = self.clock()
        with self._lock:
            start, n = self._hits.get(key, (now, 0))
            if now - start >= self.window_s:
                start, n = now, 0
            if n >= self.limit:
                self._hits[key] = (start, n)
                return False
            if key not in self._hits and len(self._hits) >= MAX_CLIENTS:
                self._hits.pop(next(iter(self._hits)))
            self._hits[key] = (start, n + 1)
            return True
