"""In-memory sliding-window rate limiting. State is per process and resets on restart."""

import threading
from collections import deque
from dataclasses import dataclass

MAX_KEYS = 10_000


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    retry_after: int = 0
    first_block: bool = False


class RateLimiter:
    def __init__(self, max_keys: int = MAX_KEYS):
        self.max_keys = max_keys
        self._hits: dict[str, deque[int]] = {}
        self._blocked: set[str] = set()
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int, now: int) -> RateDecision:
        """Counts one attempt. Blocked attempts are not counted, so the window always frees up."""
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                first = key not in self._blocked
                self._blocked.add(key)
                return RateDecision(allowed=False, retry_after=max(1, hits[0] + window - now), first_block=first)
            self._blocked.discard(key)
            hits.append(now)
            if len(self._hits) > self.max_keys:
                self._prune(window, now)
            return RateDecision(allowed=True)

    def _prune(self, window: int, now: int) -> None:
        stale = [key for key, hits in self._hits.items() if not hits or hits[-1] <= now - window]
        overflow = len(self._hits) - len(stale) - self.max_keys
        if overflow > 0:
            stale += [key for key in self._hits if key not in set(stale)][:overflow]
        for key in stale:
            self._hits.pop(key, None)
            self._blocked.discard(key)
