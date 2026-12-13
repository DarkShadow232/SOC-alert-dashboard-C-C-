"""Process-local sliding-window rate limiter for the ingestion API.

In a multi-replica deployment each pod enforces its own budget. Nginx applies a
second, cluster-wide limit at the edge (`limit_req_zone`), which is the
authoritative protection; this layer stops a single replica from being flooded.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            cutoff = now - window_seconds
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(window_seconds - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            self._sweep(now, window_seconds)
            return True, 0

    def _sweep(self, now: float, window_seconds: int) -> None:
        if now - self._last_sweep < 300:
            return
        self._last_sweep = now
        cutoff = now - window_seconds
        for key in list(self._hits):
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if not bucket:
                del self._hits[key]


limiter = SlidingWindowLimiter()
