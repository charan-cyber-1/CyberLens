"""
Enforces the two hard resource limits every active check must respect:
a total request budget and a minimum interval between requests. Every
check calls `await budget.acquire()` immediately before sending a
request — this is what makes "no destructive/unbounded scanning"
actually true rather than just documented.
"""

from __future__ import annotations

import asyncio
import time

from app.scanner.active.schemas import LimitsSpec


class RequestBudgetExceededError(Exception):
    pass


class RequestBudget:
    def __init__(self, limits: LimitsSpec):
        self.limits = limits
        self._count = 0
        self._last_request_monotonic: float | None = None
        self._lock = asyncio.Lock()

    @property
    def request_count(self) -> int:
        return self._count

    async def acquire(self) -> None:
        async with self._lock:
            if self._count >= self.limits.max_requests:
                raise RequestBudgetExceededError(
                    f"Request budget exhausted ({self.limits.max_requests} max_requests)."
                )

            now = time.monotonic()
            if self._last_request_monotonic is not None and self.limits.rate_limit > 0:
                min_interval = 1.0 / self.limits.rate_limit
                elapsed = now - self._last_request_monotonic
                if elapsed < min_interval:
                    await asyncio.sleep(min_interval - elapsed)

            self._last_request_monotonic = time.monotonic()
            self._count += 1
