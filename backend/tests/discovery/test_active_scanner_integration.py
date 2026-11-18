"""Tests for integration between Active Discovery and the Active Scanner checks."""

import uuid
from datetime import datetime, timezone

import httpx
import pytest

from app.scanner.active.checks.a01.exposed_admin_paths import ExposedAdminPathsCheck
from app.scanner.active.checks.a03.error_based_injection_indicator import ErrorBasedInjectionIndicatorCheck
from app.scanner.active.checks.a10.ssrf_parameter_indicator import SSRFParameterIndicatorCheck
from app.scanner.active.checks.base import ActiveCheckContext
from app.scanner.active.rate_limit import RequestBudget
from app.scanner.active.schemas import LimitsSpec
from app.scanner.discovery.models import (
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredParameter,
    EndpointSource,
    ParameterLocation,
)


@pytest.mark.asyncio
async def test_a03_injection_probes_discovered_endpoint_and_parameter(mocker):
    """Verify that A03 check utilizes parameters discovered by Active Discovery."""
    check = ErrorBasedInjectionIndicatorCheck()

    endpoint_url = "https://staging.example.com/products/view"
    param_name = "product_id"

    # Mock responses for baseline and test
    async def mock_get(url, params=None, **kwargs):
        if params and params.get(param_name) == "cyberlens-probe'":
            # Test request returns a SQL syntax error
            resp = httpx.Response(500, text="SQL syntax error: unclosed quotation mark near 'cyberlens-probe''")
            resp.request = httpx.Request("GET", url, params=params)
            return resp
        else:
            # Baseline request returns clean response
            resp = httpx.Response(200, text="Product details normal page")
            resp.request = httpx.Request("GET", url, params=params)
            return resp

    mock_client = mocker.MagicMock()
    mock_client.get = mock_get

    discovered_ep = DiscoveredEndpoint(
        id=str(uuid.uuid4()),
        url=f"{endpoint_url}?{param_name}=100",
        path="/products/view",
        method="GET",
        parameters=[DiscoveredParameter(name=param_name, location=ParameterLocation.QUERY)],
        source=EndpointSource.CRAWLER,
        status_code=200,
        depth=1,
    )

    context = ActiveCheckContext(
        target_url="https://staging.example.com/",
        hostname="staging.example.com",
        http_client=mock_client,
        budget=RequestBudget(LimitsSpec()),
        limits=LimitsSpec(),
        discovered_endpoints=[discovered_ep],
    )

    finding = await check.run(context)
    assert finding is not None
    assert finding.title == "Possible SQL injection (error-based indicator)"
    assert f"parameter '{param_name}' on {endpoint_url}" in finding.affected_component


@pytest.mark.asyncio
async def test_a10_ssrf_detects_parameters_from_discovery(mocker):
    """Verify that A10 check observes SSRF parameters identified by Active Discovery."""
    check = SSRFParameterIndicatorCheck()

    # Home page has clean markup without SSRF parameters
    async def mock_get(url, **kwargs):
        resp = httpx.Response(200, text="<html><body>Welcome to the home page</body></html>")
        resp.request = httpx.Request("GET", url)
        return resp

    mock_client = mocker.MagicMock()
    mock_client.get = mock_get

    # Discovery found an endpoint with webhook and url parameters
    discovered_ep = DiscoveredEndpoint(
        id=str(uuid.uuid4()),
        url="https://staging.example.com/api/v1/integrations",
        path="/api/v1/integrations",
        method="GET",
        parameters=[
            DiscoveredParameter(name="webhook", location=ParameterLocation.QUERY),
            DiscoveredParameter(name="callback", location=ParameterLocation.QUERY),
        ],
        source=EndpointSource.JAVASCRIPT,
    )

    context = ActiveCheckContext(
        target_url="https://staging.example.com/",
        hostname="staging.example.com",
        http_client=mock_client,
        budget=RequestBudget(LimitsSpec()),
        limits=LimitsSpec(),
        discovered_endpoints=[discovered_ep],
    )

    finding = await check.run(context)
    assert finding is not None
    assert "webhook" in finding.evidence
    assert "callback" in finding.evidence


@pytest.mark.asyncio
async def test_a01_admin_paths_checks_discovered_routes(mocker):
    """Verify that A01 check includes discovered admin routes in candidate paths."""
    check = ExposedAdminPathsCheck()

    custom_admin_path = "/internal-management-console"

    async def mock_get(url, **kwargs):
        if custom_admin_path in url:
            resp = httpx.Response(200, text="Internal Admin Dashboard")
            resp.request = httpx.Request("GET", url)
            return resp
        resp = httpx.Response(404, text="Not Found")
        resp.request = httpx.Request("GET", url)
        return resp

    mock_client = mocker.MagicMock()
    mock_client.get = mock_get

    discovered_ep = DiscoveredEndpoint(
        id=str(uuid.uuid4()),
        url=f"https://staging.example.com{custom_admin_path}",
        path=custom_admin_path,
        method="GET",
        source=EndpointSource.ROBOTS_TXT,
    )

    context = ActiveCheckContext(
        target_url="https://staging.example.com/",
        hostname="staging.example.com",
        http_client=mock_client,
        budget=RequestBudget(LimitsSpec()),
        limits=LimitsSpec(),
        discovered_endpoints=[discovered_ep],
    )

    finding = await check.run(context)
    assert finding is not None
    assert custom_admin_path in finding.evidence
