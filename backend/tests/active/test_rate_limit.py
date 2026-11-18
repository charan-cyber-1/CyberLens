import time

import pytest

from app.scanner.active.rate_limit import RequestBudget, RequestBudgetExceededError
from app.scanner.active.schemas import LimitsSpec


@pytest.mark.asyncio
async def test_request_budget_enforced():
    budget = RequestBudget(LimitsSpec(max_requests=2, timeout_seconds=5, rate_limit=20))
    await budget.acquire()
    await budget.acquire()
    with pytest.raises(RequestBudgetExceededError):
        await budget.acquire()


@pytest.mark.asyncio
async def test_rate_limit_enforced_via_delay():
    # rate_limit=2 req/s => minimum 0.5s between requests.
    budget = RequestBudget(LimitsSpec(max_requests=10, timeout_seconds=5, rate_limit=2))
    start = time.monotonic()
    await budget.acquire()
    await budget.acquire()
    elapsed = time.monotonic() - start
    assert elapsed >= 0.45  # allow small scheduling slack below the 0.5s floor


@pytest.mark.asyncio
async def test_timeout_value_is_carried_in_limits():
    limits = LimitsSpec(max_requests=5, timeout_seconds=3.5, rate_limit=10)
    budget = RequestBudget(limits)
    assert budget.limits.timeout_seconds == 3.5


@pytest.mark.asyncio
async def test_request_count_tracks_acquisitions():
    budget = RequestBudget(LimitsSpec(max_requests=5, timeout_seconds=5, rate_limit=20))
    assert budget.request_count == 0
    await budget.acquire()
    await budget.acquire()
    assert budget.request_count == 2
