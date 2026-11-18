import httpx
import pytest

from app.scanner.active.checks.a05.exposed_env_file import ExposedEnvFileCheck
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
async def test_exposed_env_file_detected():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/.env"
        return httpx.Response(200, text="DB_PASSWORD=hunter2\nAPI_KEY=abc123\n")

    context = _context(handler)
    finding = await ExposedEnvFileCheck().run(context)

    assert finding is not None
    assert finding.confidence.value == "confirmed"
    assert finding.owasp_category.startswith("A05")
    assert finding.evidence_detail.response.body_snippet is None  # never store secrets


@pytest.mark.asyncio
async def test_not_exposed_returns_no_finding():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not Found")

    context = _context(handler)
    finding = await ExposedEnvFileCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_html_error_page_is_not_mistaken_for_dotenv():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html><body>404 not found</body></html>")

    context = _context(handler)
    finding = await ExposedEnvFileCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_connection_error_is_reported_not_treated_as_a_clean_pass():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    context = _context(handler)
    with pytest.raises(ActiveCheckError, match="ConnectError"):
        await ExposedEnvFileCheck().run(context)


@pytest.mark.asyncio
async def test_timeout_is_reported_even_with_an_empty_httpx_message():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("")

    context = _context(handler)
    with pytest.raises(ActiveCheckError, match="timed out"):
        await ExposedEnvFileCheck().run(context)
