import httpx
import pytest

from app.scanner.active.checks.a10.ssrf_parameter_indicator import SSRFParameterIndicatorCheck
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
async def test_ssrf_relevant_parameter_flagged_as_potential():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text='<a href="/preview?url=https://example.com">Preview</a>')

    context = _context(handler)
    finding = await SSRFParameterIndicatorCheck().run(context)

    assert finding is not None
    assert finding.confidence.value == "potential"  # never confirmed without OOB evidence
    assert "url" in finding.evidence.lower()


@pytest.mark.asyncio
async def test_no_ssrf_relevant_parameters_no_finding():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<h1>Just a homepage</h1>")

    context = _context(handler)
    finding = await SSRFParameterIndicatorCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_check_never_issues_a_request_to_any_other_host():
    """The check must only ever hit context.target_url — no external probing."""
    requested_hosts = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_hosts.append(request.url.host)
        return httpx.Response(200, text='<a href="/go?redirect=http://internal/">go</a>')

    context = _context(handler)
    await SSRFParameterIndicatorCheck().run(context)

    assert requested_hosts == ["127.0.0.1"]
