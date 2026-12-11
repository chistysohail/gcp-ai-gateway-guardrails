"""Per-department sliding-window rate limiter."""

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of evaluating a department's sliding-window quota."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class SlidingWindowRateLimiter:
    """Thread-safe per-department sliding-window rate limiter."""

    def __init__(
        self,
        max_requests: int = 5,
        window_seconds: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock or time.monotonic
        self._lock = Lock()
        self._windows: dict[str, deque[float]] = {}

    def check_and_record(self, department_id: str) -> RateLimitDecision:
        """Check whether a department has remaining capacity and record the request if allowed."""
        now = self._clock()
        cutoff = now - self.window_seconds

        with self._lock:
            timestamps = self._windows.setdefault(department_id, deque())
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= self.max_requests:
                oldest = timestamps[0]
                retry_after = max(1, int((oldest + self.window_seconds) - now + 0.999))
                return RateLimitDecision(
                    allowed=False,
                    limit=self.max_requests,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )

            timestamps.append(now)
            remaining = max(0, self.max_requests - len(timestamps))
            return RateLimitDecision(
                allowed=True,
                limit=self.max_requests,
                remaining=remaining,
                retry_after_seconds=0,
            )

    def reset(self, department_id: str | None = None) -> None:
        """Clear rate-limit history for one department or all departments."""
        with self._lock:
            if department_id is None:
                self._windows.clear()
            else:
                self._windows.pop(department_id, None)
