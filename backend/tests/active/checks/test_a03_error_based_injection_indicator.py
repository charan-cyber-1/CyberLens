import httpx
import pytest

from app.scanner.active.checks.a03.error_based_injection_indicator import (
    ErrorBasedInjectionIndicatorCheck,
)
from app.scanner.active.checks.base import ActiveCheckContext, ActiveCheckError
from app.scanner.active.rate_limit import RequestBudget
from app.scanner.active.schemas import LimitsSpec


def _context(handler) -> ActiveCheckContext:
    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport)
    return ActiveCheckContext(
        target_url="http://127.0.0.1:9000",
        hostname="127.0.0.1",
        http_client=client,
        budget=RequestBudget(LimitsSpec(max_requests=10, timeout_seconds=5, rate_limit=20)),
        limits=LimitsSpec(max_requests=10, timeout_seconds=5, rate_limit=20),
    )


@pytest.mark.asyncio
async def test_differential_db_error_flagged_as_potential():
    def handler(request: httpx.Request) -> httpx.Response:
        if "%27" in request.url.query.decode():  # our probe's single quote, percent-encoded
            return httpx.Response(500, text="You have an error in your SQL syntax; mysql...")
        return httpx.Response(200, text="Welcome!")

    context = _context(handler)
    finding = await ErrorBasedInjectionIndicatorCheck().run(context)

    assert finding is not None
    assert finding.confidence.value == "potential"  # never CONFIRMED from a single signal


@pytest.mark.asyncio
async def test_error_in_both_baseline_and_test_is_not_flagged():
    # The app just always shows an error page regardless of input -- must
    # not false-positive here.
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="You have an error in your SQL syntax; mysql...")

    context = _context(handler)
    finding = await ErrorBasedInjectionIndicatorCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_no_error_signature_anywhere_is_not_flagged():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="Welcome!")

    context = _context(handler)
    finding = await ErrorBasedInjectionIndicatorCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_connection_error_is_reported_not_treated_as_a_clean_pass():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    context = _context(handler)
    with pytest.raises(ActiveCheckError):
        await ErrorBasedInjectionIndicatorCheck().run(context)
