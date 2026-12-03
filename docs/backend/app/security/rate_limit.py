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
        self._expiry: dict[str, int] = {}
        self._next_prune = 0

    def hit(self, key: str, limit: int, window: int, now: int) -> RateDecision:
        """Counts one attempt. Blocked attempts are not counted, so the window always frees up."""
        with self._lock:
            if key not in self._hits and len(self._hits) >= self.max_keys:
                if now >= self._next_prune:
                    for expired in [k for k, end in self._expiry.items() if end <= now]:
                        del self._hits[expired], self._expiry[expired]
                        self._blocked.discard(expired)
                    self._next_prune = now + 1
                if len(self._hits) >= self.max_keys:
                    return RateDecision(allowed=False, retry_after=1)
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                first = key not in self._blocked
                self._blocked.add(key)
                return RateDecision(allowed=False, retry_after=max(1, hits[0] + window - now), first_block=first)
            self._blocked.discard(key)
            hits.append(now)
            self._expiry[key] = now + window
            return RateDecision(allowed=True)
