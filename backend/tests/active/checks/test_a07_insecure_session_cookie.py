import httpx
import pytest

from app.scanner.active.checks.a07.insecure_session_cookie import InsecureSessionCookieCheck
from app.scanner.active.checks.base import ActiveCheckContext
from app.scanner.active.rate_limit import RequestBudget
from app.scanner.active.schemas import LimitsSpec


def _context(handler, target_url="https://127.0.0.1:9443") -> ActiveCheckContext:
    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport)
    return ActiveCheckContext(
        target_url=target_url,
        hostname="127.0.0.1",
        http_client=client,
        budget=RequestBudget(LimitsSpec(max_requests=10, timeout_seconds=5, rate_limit=20)),
        limits=LimitsSpec(max_requests=10, timeout_seconds=5, rate_limit=20),
    )


@pytest.mark.asyncio
async def test_missing_flags_on_session_cookie_confirmed():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Set-Cookie": "sessionid=abc123; Path=/"})

    context = _context(handler)
    finding = await InsecureSessionCookieCheck().run(context)

    assert finding is not None
    assert finding.confidence.value == "confirmed"  # directly observable from headers
    assert "Secure" in finding.evidence
    assert "HttpOnly" in finding.evidence


@pytest.mark.asyncio
async def test_fully_secured_cookie_not_flagged():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "sessionid=abc123; Secure; HttpOnly; SameSite=Lax"},
        )

    context = _context(handler)
    finding = await InsecureSessionCookieCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_non_session_cookie_ignored():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Set-Cookie": "theme=dark; Path=/"})

    context = _context(handler)
    finding = await InsecureSessionCookieCheck().run(context)
    assert finding is None


@pytest.mark.asyncio
async def test_secure_flag_not_required_over_plain_http():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Set-Cookie": "sessionid=abc; HttpOnly; SameSite=Lax"})

    context = _context(handler, target_url="http://127.0.0.1:9000")
    finding = await InsecureSessionCookieCheck().run(context)
    assert finding is None  # Secure attribute is irrelevant/expected-absent over plain HTTP
