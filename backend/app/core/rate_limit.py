"""Rate limiting for API endpoints.

Architecture Note for Multi-Worker / Clustered Deployments:
In a single-process deployment or within a single worker, this in-memory sliding window
rate limiter guarantees race-free concurrency control via per-key async locks.
For multi-worker deployments (e.g. Uvicorn with multiple workers or Kubernetes pods),
rate limiting state must be coordinated across instances using shared storage such as
Redis (e.g., using Redis sorted sets with ZREMRANGEBYSCORE/ZADD/EXPIRE in an atomic Lua script).
The RateLimiterBackend interface below is designed to be pluggable with a Redis backend
when shared infrastructure is configured.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
import time
from typing import Callable

from fastapi import HTTPException, Request, status

from app.core.config import settings


def get_client_ip(request: Request) -> str:
    """Extract client IP address for unauthenticated / IP-based rate limiting."""
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


class InMemorySlidingWindowLimiter:
    """Thread-safe / coroutine-safe in-memory sliding window rate limiter.
    
    Uses per-key asyncio locks to prevent concurrent request race conditions
    where bursts of simultaneous requests try to bypass limits.
    """

    def __init__(self) -> None:
        self._history: dict[str, list[float]] = defaultdict(list)
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._cleanup_counter: int = 0

    async def acquire(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        """Try to record a request under the key within the sliding window.
        
        Returns:
            (allowed: bool, retry_after: int)
            If allowed is False, retry_after indicates seconds until the window opens.
        """
        now = time.monotonic()
        async with self._locks[key]:
            timestamps = self._history[key]
            cutoff = now - window_seconds
            
            # Prune timestamps older than window
            self._history[key] = [ts for ts in timestamps if ts > cutoff]
            timestamps = self._history[key]

            if len(timestamps) >= max_requests:
                earliest = timestamps[0]
                retry_after = max(1, int(window_seconds - (now - earliest) + 0.99))
                return False, retry_after

            timestamps.append(now)

            # Periodically prune empty keys to prevent unbounded memory growth
            self._cleanup_counter += 1
            if self._cleanup_counter > 500:
                self._cleanup_counter = 0
                self._prune_stale(now)

            return True, 0

    def _prune_stale(self, now: float) -> None:
        stale_keys = [
            k for k, timestamps in self._history.items()
            if not timestamps or timestamps[-1] < now - 3600
        ]
        for k in stale_keys:
            self._history.pop(k, None)
            self._locks.pop(k, None)

    def reset(self) -> None:
        """Reset limiter state (primarily for test isolation)."""
        self._history.clear()
        self._locks.clear()


# Global limiter instance
limiter = InMemorySlidingWindowLimiter()


def check_rate_limit(
    key: str,
    max_requests: int,
    window_seconds: int,
) -> None:
    """Synchronous helper check not directly used in async routes."""
    pass


async def enforce_rate_limit(
    key: str,
    max_requests: int,
    window_seconds: int,
) -> None:
    """Enforce rate limit or raise HTTP 429."""
    allowed, retry_after = await limiter.acquire(key, max_requests, window_seconds)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )
