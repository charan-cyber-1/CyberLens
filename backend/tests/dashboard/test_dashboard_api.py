from datetime import datetime, timedelta, timezone
import uuid

import pytest

from app.models.scan import Scan, ScanStatus
from app.scanner.models import (
    HeaderFinding, HeaderState, OwaspFinding, ScanResult, ScanStatus as EngineStatus,
    Severity, DetectionType,
)
from app.scanner.validators.url_validator import validate_target


def _sample_result():
    now = datetime.now(timezone.utc)
    return ScanResult(
        status=EngineStatus.COMPLETED,
        target=validate_target("https://public.example/"),
        header_findings=[HeaderFinding(
            id="header-csp", title="Content Security Policy missing", category="A05",
            severity=Severity.HIGH, confidence="high", description="No CSP was returned.",
            evidence="Header missing <script>alert(1)</script>", recommendation="Add a restrictive CSP.",
            header_name="content-security-policy", state=HeaderState.MISSING,
            owasp_category="A05:2021 - Security Misconfiguration",
        )],
        owasp_findings=[OwaspFinding(
            id="owasp-a05", module="a05", owasp_category="A05:2021 - Security Misconfiguration",
            title="Passive configuration observation", severity=Severity.MEDIUM,
            confidence="high", description="Observed config posture.", evidence="server header",
            recommendation="Review server configuration.", affected_component="public.example",
            detection_type=DetectionType.PARTIAL,
        )],
        started_at=now, completed_at=now, duration_ms=12.0,
    )


@pytest.mark.asyncio
async def test_empty_dashboard_and_owasp_coverage(phase7_context):
    client, _, _ = phase7_context
    summary = await client.get("/api/dashboard/summary")
    coverage = await client.get("/api/dashboard/owasp")
    assert summary.status_code == 200
    assert summary.json() == {
        "total_scans": 0,
        "scan_status": {"pending": 0, "running": 0, "completed": 0, "failed": 0},
        "latest_risk_score": None,
        "latest_risk_level": None,
        "severity_distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
    }
    assert coverage.status_code == 200
    assert [item["category"] for item in coverage.json()["items"]] == [f"A{i:02d}" for i in range(1, 11)]
    assert all(item["scans_assessed"] == item["finding_count"] == 0 for item in coverage.json()["items"])


@pytest.mark.asyncio
async def test_login_issues_a_bearer_token_for_provisioned_user(phase7_context, monkeypatch):
    from app.api.auth import get_current_user
    from app.core.config import settings
    from app.main import app
    from httpx import ASGITransport, AsyncClient

    client, _, _ = phase7_context
    app.dependency_overrides.pop(get_current_user, None)
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", "test-only-secret-with-enough-entropy")
    assert (await client.get("/api/dashboard/summary")).status_code == 401
    invalid = await client.post("/api/auth/token", data={"username": "phase7-user", "password": "wrong"})
    assert invalid.status_code == 401
    token_response = await client.post(
        "/api/auth/token",
        data={"username": "phase7-user", "password": "UnitTest-Password-123"},
    )
    assert token_response.status_code == 200, token_response.text
    assert token_response.json()["token_type"] == "bearer"
    assert token_response.json()["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    token = token_response.json()["access_token"]
    app.dependency_overrides.pop(get_current_user, None)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as authenticated:
        response = await authenticated.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
        assert response.json()["total_scans"] == 0


@pytest.mark.asyncio
async def test_scan_lifecycle_history_detail_findings_and_downloads(phase7_context, mocker):
    client, _, user = phase7_context

    async def fake_scan(_target):
        return _sample_result()

    mocker.patch("app.services.scan_jobs.run_scan", fake_scan)
    created = await client.post("/api/scans", json={"target": "https://public.example/"})
    assert created.status_code == 202, created.text
    scan_id = created.json()["id"]
    assert created.json()["status"] == "pending"
    assert created.json()["status_url"] == f"/api/scans/{scan_id}/status"

    state = (await client.get(f"/api/scans/{scan_id}/status")).json()
    assert state["status"] == "completed"
    assert state["progress"] == 100

    history = await client.get("/api/scans?offset=0&limit=10&sort_by=created_at&order=desc")
    assert history.status_code == 200
    assert history.json()["total"] == 1
    assert history.json()["items"][0]["risk_score"] > 0

    summary = (await client.get("/api/dashboard/summary")).json()
    assert summary["total_scans"] == 1
    assert summary["scan_status"] == {"pending": 0, "running": 0, "completed": 1, "failed": 0}
    assert summary["severity_distribution"]["high"] == 1

    coverage = (await client.get("/api/dashboard/owasp")).json()["items"]
    assert coverage[4]["category"] == "A05"
    assert coverage[4]["finding_count"] == 2
    assert coverage[4]["scans_assessed"] == 1

    detail = await client.get(f"/api/scans/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["result"]["website_info"] is None
    findings = await client.get(f"/api/scans/{scan_id}/findings?severity=high&category=A05")
    assert findings.status_code == 200
    assert findings.json()["total"] == 1
    finding = findings.json()["items"][0]
    assert finding["confidence"] == "high"
    assert finding["affected_component"] == "content-security-policy"
    assert finding["recommendation"] == "Add a restrictive CSP."

    json_report = await client.get(f"/api/reports/{scan_id}?format=json")
    assert json_report.status_code == 200
    assert json_report.headers["content-disposition"].endswith(f"{scan_id}.json\"")
    assert json_report.json()["analysis"]["summary"]["total_findings"] == 2
    html_report = await client.get(f"/api/reports/{scan_id}?format=html")
    assert html_report.status_code == 200
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_report.text
    assert "<script>alert(1)</script>" not in html_report.text

    mocker.patch("app.api.routes.report.MAX_REPORT_BYTES", 1)
    too_large = await client.get(f"/api/reports/{scan_id}?format=json")
    assert too_large.status_code == 413

    assert (await client.get("/api/scans")).json()["items"][0]["id"] == scan_id


@pytest.mark.asyncio
async def test_scan_input_validation_and_active_scan_gates(phase7_context, monkeypatch):
    client, _, _ = phase7_context
    invalid = await client.post("/api/scans", json={"target": "not-a-url"})
    assert invalid.status_code == 422
    credentials = await client.post("/api/scans", json={"target": "https://user:password@public.example/"})
    assert credentials.status_code == 422
    invalid_category = await client.post("/api/scans", json={"target": "https://public.example", "categories": ["A99"]})
    assert invalid_category.status_code == 422
    from app.core.config import settings
    monkeypatch.setattr(settings, "ACTIVE_SCAN_API_KEY", "")
    no_key = await client.post("/api/scans", json={"target": "https://127.0.0.1/", "mode": "active"})
    assert no_key.status_code == 503
    monkeypatch.setattr(settings, "ACTIVE_SCAN_API_KEY", "phase7-active-key")
    private = await client.post(
        "/api/scans", json={"target": "https://127.0.0.1/", "mode": "active"},
    )
    assert private.status_code == 403


@pytest.mark.asyncio
async def test_target_query_values_are_redacted_in_history(phase7_context, mocker):
    client, _, _ = phase7_context

    async def fake_scan(_target):
        return _sample_result()

    mocker.patch("app.services.scan_jobs.run_scan", fake_scan)
    response = await client.post("/api/scans", json={"target": "https://public.example/check?token=secret-value"})
    assert response.status_code == 202
    assert "secret-value" not in response.text
    history = await client.get("/api/scans")
    assert history.status_code == 200
    assert "secret-value" not in history.text
    assert "token=%5BREDACTED%5D" in history.text


@pytest.mark.asyncio
async def test_failed_scan_persists_clear_error_state(phase7_context, mocker):
    from app.scanner.exceptions import InvalidTargetError
    client, _, _ = phase7_context

    async def fail(_target):
        raise InvalidTargetError("private resolution rejected")

    mocker.patch("app.services.scan_jobs.run_scan", fail)
    created = await client.post("/api/scans", json={"target": "https://public.example/"})
    scan_id = created.json()["id"]
    state = await client.get(created.json()["status_url"])
    assert state.status_code == 200
    assert state.json()["status"] == "failed"
    assert state.json()["error_code"] == "INVALID_TARGET"
    assert "private resolution" not in state.json()["error_message"]


@pytest.mark.asyncio
async def test_oversized_scan_result_is_rejected(phase7_context, mocker):
    client, _, _ = phase7_context

    async def fake_scan(_target):
        return _sample_result()

    mocker.patch("app.services.scan_jobs.run_scan", fake_scan)
    mocker.patch("app.services.scan_jobs.MAX_PERSISTED_RESULT_BYTES", 1)
    created = await client.post("/api/scans", json={"target": "https://public.example/"})
    state = await client.get(created.json()["status_url"])
    assert state.json()["status"] == "failed"
    assert state.json()["error_code"] == "RESULT_TOO_LARGE"


@pytest.mark.asyncio
async def test_active_scan_uses_real_result_contract_and_persists_with_both_gates(phase7_context, mocker, monkeypatch):
    from app.core.config import settings
    from app.scanner.active.models import ActiveConfidence, ActiveFinding, ActiveScanResult
    from app.scanner.models import ScanStatus

    client, _, _ = phase7_context
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "staging.example.com")
    now = datetime.now(timezone.utc)
    active_result = ActiveScanResult(
        status=ScanStatus.COMPLETED,
        target="https://staging.example.com/",
        hostname="staging.example.com",
        findings=[ActiveFinding(
            id="active-finding-1", module="a05-check", owasp_category="A05",
            title="Active configuration indicator", severity=Severity.MEDIUM,
            confidence=ActiveConfidence.POTENTIAL, description="Observed response behavior.",
            evidence="A redacted request was observed.", recommendation="Review the configuration.",
            test_id="a05-check",
        )],
        started_at=now, completed_at=now, duration_ms=3.0,
    )

    async def fake_active(self, _request):
        return active_result

    mocker.patch("app.services.scan_jobs.ActiveTestEngine.run", fake_active)
    response = await client.post(
        "/api/scans",
        json={"target": "https://staging.example.com/", "mode": "active", "categories": ["A05"]},
    )
    assert response.status_code == 202, response.text
    status = await client.get(response.json()["status_url"])
    assert status.json()["status"] == "completed"
    detail = await client.get(f"/api/scans/{response.json()['id']}")
    assert detail.json()["mode"] == "active"
    assert detail.json()["result"]["findings"][0]["test_id"] == "a05-check"


@pytest.mark.asyncio
async def test_pagination_malformed_ids_and_report_access(phase7_context):
    client, factory, user = phase7_context
    assert (await client.get("/api/scans?limit=101")).status_code == 422
    assert (await client.get("/api/scans?offset=100001")).status_code == 422
    assert (await client.get("/api/scans/not-a-uuid")).status_code == 422
    assert (await client.get(f"/api/reports/{uuid.uuid4()}?format=csv")).status_code == 422

    scan_id = str(uuid.uuid4())
    from app.models.user import User
    from app.models.user import UserRole
    other_user_id = str(uuid.uuid4())
    async with factory() as db:
        db.add(User(id=other_user_id, username="other-user", email="other@example.test",
                    password_hash="unused", role=UserRole.USER, is_active=True))
        db.add(Scan(id=scan_id, user_id=other_user_id, target="https://other.example/",
                    status=ScanStatus.PENDING, mode="passive", progress=0))
        await db.commit()
    assert (await client.get(f"/api/scans/{scan_id}")).status_code == 404
    assert (await client.get(f"/api/reports/{scan_id}")).status_code == 404

    own_id = str(uuid.uuid4())
    async with factory() as db:
        db.add(Scan(id=own_id, user_id=user.id, target="https://public.example/",
                    status=ScanStatus.RUNNING, mode="passive", progress=20))
        await db.commit()
    not_ready = await client.get(f"/api/reports/{own_id}")
    assert not_ready.status_code == 409


@pytest.mark.asyncio
async def test_history_filter_sort_and_pagination(phase7_context):
    client, factory, user = phase7_context
    base = datetime.now(timezone.utc)
    async with factory() as db:
        db.add_all([
            Scan(id=str(uuid.uuid4()), user_id=user.id, target="https://z.example/",
                 status=ScanStatus.COMPLETED, mode="passive", progress=100,
                 created_at=base, updated_at=base),
            Scan(id=str(uuid.uuid4()), user_id=user.id, target="https://a.example/",
                 status=ScanStatus.FAILED, mode="active", progress=100,
                 created_at=base + timedelta(seconds=1), updated_at=base + timedelta(seconds=1)),
        ])
        await db.commit()
    filtered = await client.get("/api/scans?status=completed&mode=passive&target=z.example")
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    sorted_page = await client.get("/api/scans?sort_by=target&order=asc&offset=0&limit=1")
    assert sorted_page.json()["items"][0]["target"] == "https://a.example/"
    assert sorted_page.json()["total"] == 2


@pytest.mark.asyncio
async def test_database_failure_returns_generic_server_error(phase7_context):
    from app.database.session import get_db
    from app.main import app
    from httpx import ASGITransport, AsyncClient

    async def failing_db():
        raise RuntimeError("database password should not leak")
        yield

    app.dependency_overrides[get_db] = failing_db
    async with AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test") as client:
        response = await client.get("/api/dashboard/summary")
    assert response.status_code == 500
    assert "password" not in response.text.lower()
