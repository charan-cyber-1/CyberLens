import httpx
import pytest

from app.scanner.active.checks.a06.outdated_server_banner import OutdatedServerBannerCheck
from app.scanner.active.checks.base import ActiveCheckContext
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
async def test_outdated_nginx_version_flagged():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Server": "nginx/1.18.0"})

    context = _context(handler)
    finding = await OutdatedServerBannerCheck().run(context)

    assert finding is not None
    assert finding.confidence.value == "potential"
    assert "nginx" in finding.title.lower()


@pytest.mark.asyncio
async def test_current_nginx_version_not_flagged():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Server": "nginx/1.27.0"})

    context = _context(handler)
    finding = await OutdatedServerBannerCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_product_name_without_version_is_not_flagged():
    # Never claim vulnerable from product name alone.
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Server": "nginx"})

    context = _context(handler)
    finding = await OutdatedServerBannerCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_no_server_header_is_not_flagged():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200)

    context = _context(handler)
    finding = await OutdatedServerBannerCheck().run(context)
    assert finding is None
