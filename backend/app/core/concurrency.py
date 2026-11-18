"""Scan concurrency controls.

Architecture Note for Multi-Worker Deployments:
- For persisted scans (`POST /api/scans`), concurrency is evaluated directly against
  the database (`status IN ('pending', 'running')`). This provides authoritative cross-worker
  and cross-instance concurrency enforcement across any number of backend workers.
- For stateless scans (`POST /api/scan`, `POST /api/active-scan`), in-flight execution is
  coordinated via the in-memory concurrency manager with atomic lock reservations.
  In a multi-worker production cluster, cross-worker coordination for stateless scans
  would require an external distributed lock/semaphore manager (e.g. Redis Redlock).
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.scan import Scan, ScanStatus


class ScanConcurrencyManager:
    """In-memory concurrency reservation manager for stateless scan endpoints."""

    def __init__(self) -> None:
        self._user_counts: dict[str, int] = {}
        self._global_count: int = 0
        self._lock = asyncio.Lock()

    async def acquire(self, user_id: str, max_user: int, max_global: int) -> None:
        """Atomically reserve a concurrency slot or raise HTTP 429."""
        async with self._lock:
            if self._global_count >= max_global:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Global concurrent scan capacity reached. Please retry shortly.",
                )
            user_current = self._user_counts.get(user_id, 0)
            if user_current >= max_user:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Maximum concurrent scans reached for your account. Please wait for an existing scan to finish.",
                )
            self._global_count += 1
            self._user_counts[user_id] = user_current + 1

    async def release(self, user_id: str) -> None:
        """Release a reserved concurrency slot."""
        async with self._lock:
            if self._global_count > 0:
                self._global_count -= 1
            user_current = self._user_counts.get(user_id, 0)
            if user_current <= 1:
                self._user_counts.pop(user_id, None)
            else:
                self._user_counts[user_id] = user_current - 1

    def reset(self) -> None:
        """Reset counts (used for test isolation)."""
        self._user_counts.clear()
        self._global_count = 0


# Global stateless scan concurrency manager
concurrency_manager = ScanConcurrencyManager()


@asynccontextmanager
async def reserve_scan_slot(
    user_id: str,
    max_user: int | None = None,
    max_global: int | None = None,
) -> AsyncGenerator[None, None]:
    """Async context manager that safely reserves and releases a scan slot."""
    m_user = max_user if max_user is not None else settings.MAX_CONCURRENT_SCANS_PER_USER
    m_global = max_global if max_global is not None else settings.MAX_CONCURRENT_SCANS_GLOBAL
    await concurrency_manager.acquire(user_id, m_user, m_global)
    try:
        yield
    finally:
        await concurrency_manager.release(user_id)


async def check_persisted_scan_concurrency(
    db: AsyncSession,
    user_id: str,
    max_user: int | None = None,
    max_global: int | None = None,
) -> None:
    """Check database-backed concurrency for persisted scans (works across all workers)."""
    m_user = max_user if max_user is not None else settings.MAX_CONCURRENT_SCANS_PER_USER
    m_global = max_global if max_global is not None else settings.MAX_CONCURRENT_SCANS_GLOBAL

    active_statuses = (ScanStatus.PENDING, ScanStatus.RUNNING)

    # Check global active scans
    global_active = await db.scalar(
        select(func.count()).select_from(Scan).where(Scan.status.in_(active_statuses))
    ) or 0
    if global_active >= m_global:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Global concurrent scan capacity reached. Please retry shortly.",
        )

    # Check user active scans
    user_active = await db.scalar(
        select(func.count()).select_from(Scan).where(
            Scan.user_id == user_id,
            Scan.status.in_(active_statuses),
        )
    ) or 0
    if user_active >= m_user:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Maximum concurrent scans reached for your account. Please wait for an existing scan to finish.",
        )
