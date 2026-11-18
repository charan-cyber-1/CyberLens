"""Tests for database integration, persistence, and API endpoints for Discovery."""

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select

from app.core.config import settings
from app.models.scan import DiscoveredEndpointRow, Scan, ScanStatus
from app.scanner.discovery.models import (
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredParameter,
    DiscoveryResult,
    EndpointSource,
    ParameterLocation,
)


@pytest.fixture
def authorized(monkeypatch):
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "staging.example.com")
    monkeypatch.setattr(settings, "ACTIVE_SCAN_API_KEY", "phase7-active-key")


@pytest.mark.asyncio
async def test_discovered_endpoint_row_db_operations(phase7_context):
    _, factory, user = phase7_context
    scan_id = str(uuid.uuid4())
    async with factory() as db:
        scan = Scan(
            id=scan_id,
            user_id=user.id,
            target="https://staging.example.com/",
            mode="discovery",
            status=ScanStatus.COMPLETED,
            progress=100,
        )
        db.add(scan)
        await db.commit()

        # Add discovered endpoints
        ep1 = DiscoveredEndpointRow(
            id=str(uuid.uuid4()),
            scan_id=scan.id,
            url="https://staging.example.com/api/v1/users",
            path="/api/v1/users",
            method="GET",
            parameters=[{"name": "page", "location": "query"}],
            content_type="application/json",
            source="javascript",
            status_code=200,
            depth=1,
        )
        ep2 = DiscoveredEndpointRow(
            id=str(uuid.uuid4()),
            scan_id=scan.id,
            url="https://staging.example.com/login",
            path="/login",
            method="POST",
            parameters=[{"name": "username", "location": "body"}],
            content_type="application/x-www-form-urlencoded",
            source="form",
            status_code=200,
            depth=0,
        )
        db.add_all([ep1, ep2])
        await db.commit()

        # Query and count
        count = await db.scalar(
            select(func.count()).select_from(DiscoveredEndpointRow).where(DiscoveredEndpointRow.scan_id == scan.id)
        )
        assert count == 2

        # Filter by method
        get_eps = (await db.scalars(
            select(DiscoveredEndpointRow).where(
                DiscoveredEndpointRow.scan_id == scan.id, DiscoveredEndpointRow.method == "GET"
            )
        )).all()
        assert len(get_eps) == 1
        assert get_eps[0].path == "/api/v1/users"

        # Cascade delete
        await db.delete(scan)
        await db.commit()

        count_after = await db.scalar(
            select(func.count()).select_from(DiscoveredEndpointRow).where(DiscoveredEndpointRow.scan_id == scan.id)
        )
        assert count_after == 0


@pytest.mark.asyncio
async def test_discovery_mode_scan_execution_and_api_endpoints(phase7_context, mocker, authorized):
    client, _, _ = phase7_context

    now = datetime.now(timezone.utc)
    mock_discovery = DiscoveryResult(
        status="completed",
        target="https://staging.example.com/",
        hostname="staging.example.com",
        endpoints=[
            DiscoveredEndpoint(
                id=str(uuid.uuid4()),
                url="https://staging.example.com/about",
                path="/about",
                method="GET",
                source=EndpointSource.CRAWLER,
                status_code=200,
                depth=1,
            ),
            DiscoveredEndpoint(
                id=str(uuid.uuid4()),
                url="https://staging.example.com/api/search?q=test",
                path="/api/search",
                method="GET",
                parameters=[DiscoveredParameter(name="q", location=ParameterLocation.QUERY)],
                source=EndpointSource.JAVASCRIPT,
                status_code=200,
                depth=2,
            ),
        ],
        forms=[
            DiscoveredForm(
                id="form-1",
                action="https://staging.example.com/contact",
                method="POST",
                enctype="application/x-www-form-urlencoded",
                inputs=[DiscoveredParameter(name="email", location=ParameterLocation.BODY)],
                source_url="https://staging.example.com/",
            )
        ],
        total_discovered=2,
        pages_crawled=2,
        requests_made=5,
        started_at=now,
        completed_at=now,
        duration_ms=10.0,
    )

    async def fake_discover(self, target, **kwargs):
        return mock_discovery

    mocker.patch("app.scanner.discovery.engine.ActiveDiscoveryEngine.discover", fake_discover)

    # 1. Trigger discovery mode scan
    res = await client.post("/api/scans", json={"target": "https://staging.example.com/", "mode": "discovery"})
    assert res.status_code == 202
    scan_id = res.json()["id"]

    # 2. Check scan details
    detail_res = await client.get(f"/api/scans/{scan_id}")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["mode"] == "discovery"
    assert detail["status"] == "completed"
    assert detail["discovery"] is not None
    assert detail["discovery"]["total_discovered"] == 2
    assert detail["discovered_endpoints_count"] == 2

    # 3. Check /endpoints endpoint with pagination and search
    ep_res = await client.get(f"/api/scans/{scan_id}/endpoints?limit=10")
    assert ep_res.status_code == 200
    ep_data = ep_res.json()
    assert ep_data["total"] == 2
    assert len(ep_data["items"]) == 2

    # Filter by search
    search_res = await client.get(f"/api/scans/{scan_id}/endpoints?search=search")
    assert search_res.status_code == 200
    assert search_res.json()["total"] == 1
    assert search_res.json()["items"][0]["path"] == "/api/search"

    # 4. Check /forms endpoint
    forms_res = await client.get(f"/api/scans/{scan_id}/forms")
    assert forms_res.status_code == 200
    forms = forms_res.json()
    assert len(forms) == 1
    assert forms[0]["action"] == "https://staging.example.com/contact"
    assert forms[0]["method"] == "POST"

    # 5. Check report endpoint includes discovery
    rep_res = await client.get(f"/api/reports/{scan_id}?format=html")
    assert rep_res.status_code == 200
    assert "Attack Surface &amp; Discovered Endpoints" in rep_res.text or "Attack Surface & Discovered Endpoints" in rep_res.text
    assert "/about" in rep_res.text
    assert "/api/search" in rep_res.text


@pytest.mark.asyncio
async def test_standalone_active_discovery_api(phase7_context, mocker, authorized):
    client, _, _ = phase7_context

    now = datetime.now(timezone.utc)
    mock_discovery = DiscoveryResult(
        status="completed",
        target="https://staging.example.com/",
        hostname="staging.example.com",
        endpoints=[
            DiscoveredEndpoint(
                id=str(uuid.uuid4()),
                url="https://staging.example.com/admin",
                path="/admin",
                method="GET",
                source=EndpointSource.ROBOTS_TXT,
                status_code=None,
                depth=0,
            )
        ],
        total_discovered=1,
        pages_crawled=1,
        requests_made=2,
        started_at=now,
        completed_at=now,
        duration_ms=5.0,
    )

    async def fake_discover(self, target, **kwargs):
        return mock_discovery

    mocker.patch("app.scanner.discovery.engine.ActiveDiscoveryEngine.discover", fake_discover)

    # Missing API key -> 401
    res_no_key = await client.post("/api/active-discovery", json={"target": "https://staging.example.com/"})
    assert res_no_key.status_code == 401

    # With API key -> 200
    res = await client.post(
        "/api/active-discovery",
        json={"target": "https://staging.example.com/"},
        headers={"X-Active-Scan-Key": "phase7-active-key"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "completed"
    assert data["total_discovered"] == 1
    assert data["endpoints"][0]["path"] == "/admin"
