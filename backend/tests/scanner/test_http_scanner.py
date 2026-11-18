import httpx
import pytest

from app.scanner.http_scanner import scan_http
from app.scanner.safe_http import PinnedHTTPClient, UnsafeTargetError, resolve_public_ips


@pytest.mark.asyncio
async def test_pinned_client_uses_vetted_ip_host_header_and_sni():
    seen = []

    async def handler(request):
        seen.append(request)
        return httpx.Response(200, request=request)

    async with PinnedHTTPClient(
        "https://public.example/path", ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    ) as client:
        response = await client.get("https://public.example/path")

    assert response.status_code == 200
    assert str(seen[0].url).startswith("https://93.184.216.34/")
    assert seen[0].headers["host"] == "public.example"
    assert seen[0].extensions["sni_hostname"] == "public.example"


@pytest.mark.asyncio
async def test_pinned_client_does_not_follow_redirect_to_private_address():
    seen = []

    async def handler(request):
        seen.append(request)
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"}, request=request)

    async with PinnedHTTPClient(
        "https://public.example/", ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    ) as client:
        response = await client.get("https://public.example/", follow_redirects=True)

    assert response.status_code == 302
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_pinned_client_rejects_different_origin_before_request():
    async with PinnedHTTPClient("https://public.example/", ["93.184.216.34"],
                                transport=httpx.MockTransport(lambda r: httpx.Response(200, request=r))) as client:
        with pytest.raises(UnsafeTargetError):
            await client.get("http://127.0.0.1/")


@pytest.mark.asyncio
async def test_pinned_client_rejects_unsafe_supplied_ip():
    async with PinnedHTTPClient("https://public.example/", ["127.0.0.1"],
                                transport=httpx.MockTransport(lambda r: httpx.Response(200, request=r))) as client:
        with pytest.raises(UnsafeTargetError):
            await client.get("https://public.example/")


@pytest.mark.asyncio
async def test_dns_result_with_any_private_answer_is_rejected(monkeypatch):
    import asyncio
    class FakeLoop:
        async def getaddrinfo(self, *_args, **_kwargs):
            return [(None, None, None, None, ("93.184.216.34", 0)),
                    (None, None, None, None, ("10.1.2.3", 0))]
    monkeypatch.setattr(asyncio, "get_running_loop", lambda: FakeLoop())
    with pytest.raises(UnsafeTargetError):
        await resolve_public_ips("rebinding.example")


@pytest.mark.asyncio
async def test_http_scanner_returns_redirect_without_following(monkeypatch):
    async def handler(request):
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/"}, request=request)
    monkeypatch.setattr(
        "app.scanner.http_scanner.PinnedHTTPClient",
        lambda *args, **kwargs: PinnedHTTPClient(
            *args, **kwargs, transport=httpx.MockTransport(handler)
        ),
    )
    result = await scan_http("https://public.example/", ["93.184.216.34"])
    assert result["success"] is True
    assert result["status_code"] == 302
    assert result["final_url"] == "https://public.example/"
