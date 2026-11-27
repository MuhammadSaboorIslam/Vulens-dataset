from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, limit, window_seconds=60.0):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, n=1):
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 10_000:
                for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
                    del self._hits[k]
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) + n > self.limit:
                return False
            q.extend([now] * n)
            return True

    def reset(self):
        with self._lock:
            self._hits.clear()
