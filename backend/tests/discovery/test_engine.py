"""Tests for ActiveDiscoveryEngine: scope validation, crawl limits, same-origin, and failure handling."""

import httpx
import pytest

from app.core.config import settings
from app.scanner.active.authorization import TargetNotAuthorizedError
from app.scanner.discovery.engine import ActiveDiscoveryEngine
from app.scanner.discovery.models import DiscoveryConfig, EndpointSource


@pytest.fixture
def authorized_host(monkeypatch):
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "staging.example.com")


@pytest.mark.asyncio
async def test_unauthorized_target_fails_closed():
    engine = ActiveDiscoveryEngine()
    with pytest.raises(TargetNotAuthorizedError):
        await engine.discover("https://unauthorized.com/")


from app.scanner.exceptions import InvalidTargetError
from app.scanner.safe_http import UnsafeTargetError


@pytest.mark.asyncio
async def test_ssrf_private_ip_is_blocked_before_request(authorized_host, monkeypatch, mocker):
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "127.0.0.1,192.168.1.1,10.0.0.1,staging.example.com")
    engine = ActiveDiscoveryEngine()
    # 1. Direct private IP literal rejected
    with pytest.raises((InvalidTargetError, TargetNotAuthorizedError)):
        await engine.discover("http://127.0.0.1/")

    # 2. Hostname resolving to private IP rejected (DNS rebinding / SSRF protection)
    mocker.patch(
        "app.scanner.discovery.engine.resolve_public_ips",
        side_effect=UnsafeTargetError("Target hostname resolves to a private address"),
    )
    with pytest.raises(TargetNotAuthorizedError, match="private address"):
        await engine.discover("https://staging.example.com/")



@pytest.mark.asyncio
async def test_crawler_discovers_links_forms_and_api_routes(authorized_host, mocker):
    """
    Simulate a realistic website with:
    - robots.txt defining disallow /admin and sitemap
    - sitemap.xml defining /sitemap-page
    - HTML page with links, a search form, and a script tag
    - external JS file defining API routes
    """
    mocker.patch(
        "app.scanner.discovery.engine.resolve_public_ips",
        return_value=["93.184.216.34"],
    )

    responses = {
        "https://staging.example.com/robots.txt": httpx.Response(
            200,
            text="User-agent: *\nDisallow: /admin\nSitemap: https://staging.example.com/sitemap.xml",
            headers={"content-type": "text/plain"},
        ),
        "https://staging.example.com/sitemap.xml": httpx.Response(
            200,
            text="""<urlset><url><loc>https://staging.example.com/sitemap-route?tab=info</loc></url></urlset>""",
            headers={"content-type": "application/xml"},
        ),
        "https://staging.example.com/": httpx.Response(
            200,
            text="""
            <html>
            <head><script src="/static/bundle.js"></script></head>
            <body>
                <a href="/dashboard">Dashboard</a>
                <a href="https://external.com/out">External</a>
                <form action="/login" method="POST">
                    <input type="text" name="user">
                    <input type="password" name="pass">
                </form>
            </body>
            </html>
            """,
            headers={"content-type": "text/html; charset=utf-8"},
        ),
        "https://staging.example.com/dashboard": httpx.Response(
            200,
            text="""
            <html><body>
                <a href="/dashboard/settings">Settings</a>
            </body></html>
            """,
            headers={"content-type": "text/html"},
        ),
        "https://staging.example.com/dashboard/settings": httpx.Response(
            200,
            text="""<html><body>Settings page</body></html>""",
            headers={"content-type": "text/html"},
        ),
        "https://staging.example.com/static/bundle.js": httpx.Response(
            200,
            text="""
            function loadItems() { return axios.get('/api/v1/items?limit=10'); }
            function createItem(data) { return axios.post('/api/v1/items/create', data); }
            """,
            headers={"content-type": "application/javascript"},
        ),
        "https://staging.example.com/sitemap-route?tab=info": httpx.Response(
            200,
            text="""<html><body>Sitemap info page</body></html>""",
            headers={"content-type": "text/html"},
        ),
    }

    async def mock_get(self, url, **kwargs):
        clean_url = str(url)
        if clean_url in responses:
            resp = responses[clean_url]
            resp.request = httpx.Request("GET", clean_url)
            return resp
        resp = httpx.Response(404, text="Not Found")
        resp.request = httpx.Request("GET", clean_url)
        return resp

    mocker.patch("app.scanner.safe_http.PinnedHTTPClient.get", mock_get)

    config = DiscoveryConfig(
        max_depth=3,
        max_pages=20,
        max_requests=30,
        rate_limit=100.0,
    )
    engine = ActiveDiscoveryEngine(config)
    result = await engine.discover("https://staging.example.com/")

    assert result.status == "completed"
    assert result.total_discovered >= 6
    assert result.pages_crawled >= 3

    paths = {e.path: e for e in result.endpoints}

    # 1. robots.txt endpoint & discovered route
    assert "/robots.txt" in paths
    assert "/admin" in paths

    # 2. sitemap.xml endpoint & discovered route
    assert "/sitemap.xml" in paths
    assert "/sitemap-route" in paths
    assert any(p.name == "tab" for p in paths["/sitemap-route"].parameters)

    # 3. Crawler links
    assert "/" in paths
    assert "/dashboard" in paths
    assert "/dashboard/settings" in paths

    # 4. Same-origin enforcement: external link was NOT crawled
    assert not any("external.com" in e.url for e in result.endpoints)

    # 5. Form extraction without submitting
    assert len(result.forms) >= 1
    login_form = next(f for f in result.forms if f.action == "https://staging.example.com/login")
    assert login_form.method == "POST"
    input_names = {i.name for i in login_form.inputs}
    assert "user" in input_names
    assert "pass" in input_names

    # 6. JavaScript references
    assert "/api/v1/items" in paths
    assert paths["/api/v1/items"].method == "GET"
    assert any(p.name == "limit" for p in paths["/api/v1/items"].parameters)
    assert "/api/v1/items/create" in paths
    assert paths["/api/v1/items/create"].method == "POST"


@pytest.mark.asyncio
async def test_crawl_depth_limit_enforced(authorized_host, mocker):
    mocker.patch(
        "app.scanner.discovery.engine.resolve_public_ips",
        return_value=["93.184.216.34"],
    )

    # Chain of depth: / -> /depth1 -> /depth2 -> /depth3
    responses = {
        "https://staging.example.com/": httpx.Response(
            200, text="<a href='/depth1'>D1</a>", headers={"content-type": "text/html"}
        ),
        "https://staging.example.com/depth1": httpx.Response(
            200, text="<a href='/depth2'>D2</a>", headers={"content-type": "text/html"}
        ),
        "https://staging.example.com/depth2": httpx.Response(
            200, text="<a href='/depth3'>D3</a>", headers={"content-type": "text/html"}
        ),
        "https://staging.example.com/depth3": httpx.Response(
            200, text="<a href='/depth4'>D4</a>", headers={"content-type": "text/html"}
        ),
    }

    async def mock_get(self, url, **kwargs):
        u = str(url)
        resp = responses.get(u, httpx.Response(404, text="Not Found"))
        resp.request = httpx.Request("GET", u)
        return resp

    mocker.patch("app.scanner.safe_http.PinnedHTTPClient.get", mock_get)

    # Max depth = 1: Should crawl / (depth 0) and /depth1 (depth 1), but not /depth2 or /depth3
    config = DiscoveryConfig(
        max_depth=1,
        max_pages=20,
        max_requests=20,
        rate_limit=100.0,
        check_robots=False,
        check_sitemap=False,
    )
    engine = ActiveDiscoveryEngine(config)
    result = await engine.discover("https://staging.example.com/")

    crawled_urls = {e.url for e in result.endpoints if e.status_code == 200}
    assert "https://staging.example.com/" in crawled_urls
    assert "https://staging.example.com/depth1" in crawled_urls
    assert "https://staging.example.com/depth2" not in crawled_urls


@pytest.mark.asyncio
async def test_max_requests_and_max_pages_caps(authorized_host, mocker):
    mocker.patch(
        "app.scanner.discovery.engine.resolve_public_ips",
        return_value=["93.184.216.34"],
    )

    async def mock_get(self, url, **kwargs):
        u = str(url)
        # Infinite links generator
        resp = httpx.Response(
            200,
            text=f"<a href='{u}/next1'>1</a><a href='{u}/next2'>2</a>",
            headers={"content-type": "text/html"},
        )
        resp.request = httpx.Request("GET", u)
        return resp

    mocker.patch("app.scanner.safe_http.PinnedHTTPClient.get", mock_get)

    config = DiscoveryConfig(
        max_depth=5,
        max_pages=4,
        max_requests=5,
        rate_limit=100.0,
        check_robots=False,
        check_sitemap=False,
    )
    engine = ActiveDiscoveryEngine(config)
    result = await engine.discover("https://staging.example.com/")

    assert result.requests_made <= 5
    assert result.pages_crawled <= 4
    assert any("page limit" in lim.lower() for lim in result.limitations)

    # Test request budget cap explicitly
    config_req = DiscoveryConfig(
        max_depth=5,
        max_pages=10,
        max_requests=2,
        rate_limit=100.0,
        check_robots=False,
        check_sitemap=False,
    )
    result_req = await ActiveDiscoveryEngine(config_req).discover("https://staging.example.com/")
    assert result_req.requests_made == 2
    assert any("maximum request budget" in lim.lower() for lim in result_req.limitations)


@pytest.mark.asyncio
async def test_failure_handling_and_partial_status(authorized_host, mocker):
    mocker.patch(
        "app.scanner.discovery.engine.resolve_public_ips",
        return_value=["93.184.216.34"],
    )

    call_count = 0

    async def mock_get(self, url, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            resp = httpx.Response(
                200,
                text="<a href='/ok'>OK</a><a href='/fails'>Fails</a>",
                headers={"content-type": "text/html"},
            )
            resp.request = httpx.Request("GET", str(url))
            return resp
        elif "/fails" in str(url):
            raise httpx.ReadTimeout("Simulated read timeout")
        else:
            resp = httpx.Response(200, text="OK Page", headers={"content-type": "text/html"})
            resp.request = httpx.Request("GET", str(url))
            return resp

    mocker.patch("app.scanner.safe_http.PinnedHTTPClient.get", mock_get)

    config = DiscoveryConfig(
        max_depth=2,
        max_pages=5,
        max_requests=5,
        rate_limit=100.0,
        check_robots=False,
        check_sitemap=False,
    )
    engine = ActiveDiscoveryEngine(config)
    result = await engine.discover("https://staging.example.com/")

    assert result.status == "partial"
    assert len(result.module_errors) >= 1
    assert any("timed out" in e.message.lower() for e in result.module_errors)
    assert any("/ok" in e.path for e in result.endpoints)
