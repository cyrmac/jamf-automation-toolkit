"""Small client-side limiter so a full inventory export does not burst the API."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable


class RateLimiter:
    """Enforce a minimum interval between calls. A rate of zero disables it."""

    def __init__(
        self,
        requests_per_second: float,
        *,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ):
        self._interval = 0.0 if requests_per_second <= 0 else 1.0 / requests_per_second
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        if self._interval <= 0:
            return
        with self._lock:
            now = self._clock()
            delay = self._next - now
            if delay > 0:
                self._sleep(delay)
                now = self._clock()
            self._next = now + self._interval
