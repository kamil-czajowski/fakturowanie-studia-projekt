"""In-memory sliding-window rate limiter (brute force / abuse protection).

Good enough for a single instance. With several replicas the counters must be shared
(e.g. Redis) - in the target cloud architecture this is complemented by an AWS WAF
rate-based rule on ``/api/v1/auth/login`` (see docs/RAPORT.md).
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable


class SlidingWindowRateLimiter:
    def __init__(
        self,
        *,
        max_events: int,
        window_seconds: float,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_events = max_events
        self._window = window_seconds
        self._max_keys = max_keys
        self._clock = clock
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def hit(self, key: str) -> float | None:
        """Register an attempt. Returns ``None`` if allowed, otherwise seconds to wait."""
        now = self._clock()
        with self._lock:
            events = self._events.get(key)
            if events is None:
                # Bounded memory: evict the least recently used key instead of growing forever.
                if len(self._events) >= self._max_keys:
                    self._events.popitem(last=False)
                events = deque()
                self._events[key] = events
            else:
                self._events.move_to_end(key)
            while events and now - events[0] >= self._window:
                events.popleft()
            if len(events) >= self._max_events:
                return max(self._window - (now - events[0]), 0.0)
            events.append(now)
            return None
