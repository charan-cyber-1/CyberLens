import httpx
import pytest

from app.scanner.active.checks.a01.exposed_admin_paths import ExposedAdminPathsCheck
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
        budget=RequestBudget(LimitsSpec(max_requests=20, timeout_seconds=5, rate_limit=20)),
        limits=LimitsSpec(max_requests=20, timeout_seconds=5, rate_limit=20),
    )


@pytest.mark.asyncio
async def test_unauthenticated_admin_path_flagged_as_potential():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/admin":
            return httpx.Response(200, text="Admin Dashboard")
        return httpx.Response(404)

    context = _context(handler)
    finding = await ExposedAdminPathsCheck().run(context)

    assert finding is not None
    assert finding.confidence.value == "potential"  # never CONFIRMED from this signal alone


@pytest.mark.asyncio
async def test_all_admin_paths_protected_returns_no_finding():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403)

    context = _context(handler)
    finding = await ExposedAdminPathsCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_failed_paths_with_no_hit_make_the_check_inconclusive_error():
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            raise httpx.ConnectError("refused")
        return httpx.Response(404)

    context = _context(handler)
    with pytest.raises(ActiveCheckError, match="1 of 5 requests failed"):
        await ExposedAdminPathsCheck().run(context)


@pytest.mark.asyncio
async def test_a_hit_is_still_reported_even_if_other_paths_failed():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/admin":
            raise httpx.ReadTimeout("")
        if request.url.path == "/manage":
            return httpx.Response(200, text="Manage")
        return httpx.Response(404)

    context = _context(handler)
    finding = await ExposedAdminPathsCheck().run(context)
    assert finding is not None
    assert finding.affected_component == "/manage"
