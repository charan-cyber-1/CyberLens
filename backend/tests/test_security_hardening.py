"""Step 1: Critical Backend Security Hardening automated test suite."""

import asyncio
from datetime import datetime, timedelta, timezone
import uuid

import bcrypt
from httpx import ASGITransport, AsyncClient
from jose import jwt
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.analysis.models import AnalysisResult, SecuritySummary
from app.api.auth import _auth_configured, create_access_token, get_current_user
from app.core.concurrency import concurrency_manager, reserve_scan_slot
from app.core.config import settings
from app.core.rate_limit import limiter
from app.database.base import Base
from app.database.session import get_db
from app.main import app as fastapi_app
from app.models.scan import Scan, ScanStatus
from app.models.user import User, UserRole
from app.scanner.models import ScanResult, ScanStatus as EngineStatus
from app.scanner.validators.url_validator import validate_target
from app.services import scan_jobs
import app.models  # noqa: F401


@pytest.fixture
async def security_db_context(monkeypatch):
    """Test fixture with an in-memory SQLite database, clean rate limiter and isolated settings."""
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    test_secret = "test-only-secret-with-at-least-32-bytes-of-entropy"
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", test_secret)
    monkeypatch.setattr(settings, "JWT_ALGORITHM", "HS256")
    monkeypatch.setattr(settings, "ACTIVE_SCAN_API_KEY", "operator-active-key")
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "public.example,staging.example.com")
    monkeypatch.setattr(scan_jobs, "session_factory", factory)

    # Clean rate limiter and concurrency state
    limiter.reset()
    concurrency_manager.reset()

    # Create User A: active and verified
    pwd_hash = bcrypt.hashpw(b"UserA-Password-123", bcrypt.gensalt(rounds=4)).decode("ascii")
    user_a = User(
        id=str(uuid.uuid4()),
        username="user-a",
        email="usera@example.test",
        password_hash=pwd_hash,
        is_active=True,
        is_verified=True,
    )

    # Create User B: active and verified
    user_b = User(
        id=str(uuid.uuid4()),
        username="user-b",
        email="userb@example.test",
        password_hash=pwd_hash,
        is_active=True,
        is_verified=True,
    )

    # Create Inactive User
    user_inactive = User(
        id=str(uuid.uuid4()),
        username="user-inactive",
        email="inactive@example.test",
        password_hash=pwd_hash,
        is_active=False,
        is_verified=True,
    )

    # Create Unverified User
    user_unverified = User(
        id=str(uuid.uuid4()),
        username="user-unverified",
        email="unverified@example.test",
        password_hash=pwd_hash,
        is_active=True,
        is_verified=False,
    )

    async with factory() as session:
        session.add_all([user_a, user_b, user_inactive, user_unverified])
        await session.commit()

    async def override_db():
        async with factory() as session:
            yield session

    fastapi_app.dependency_overrides[get_db] = override_db

    async with AsyncClient(transport=ASGITransport(app=fastapi_app), base_url="http://test") as client:
        yield {
            "client": client,
            "factory": factory,
            "user_a": user_a,
            "user_b": user_b,
            "user_inactive": user_inactive,
            "user_unverified": user_unverified,
            "secret": test_secret,
        }

    fastapi_app.dependency_overrides.clear()
    limiter.reset()
    concurrency_manager.reset()
    await engine.dispose()


# ---------------------------------------------------------------------------
# 1. Authentication Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_auth_no_token_returns_401(security_db_context):
    client = security_db_context["client"]
    for path in ["/api/scan", "/api/analysis", "/api/scans", "/api/dashboard"]:
        res = await client.post(path, json={}) if path in ["/api/scan", "/api/analysis", "/api/scans"] else await client.get(path)
        assert res.status_code == 401, f"{path} should return 401 without token"
        assert res.headers.get("www-authenticate") == "Bearer"


@pytest.mark.asyncio
async def test_auth_invalid_token_rejected(security_db_context):
    client = security_db_context["client"]
    headers = {"Authorization": "Bearer invalid.jwt.token"}
    res = await client.get("/api/dashboard", headers=headers)
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_auth_expired_token_rejected(security_db_context):
    client = security_db_context["client"]
    user_a = security_db_context["user_a"]
    secret = security_db_context["secret"]

    expired_time = datetime.now(timezone.utc) - timedelta(hours=1)
    payload = {
        "sub": user_a.id,
        "iat": expired_time - timedelta(minutes=30),
        "exp": expired_time,
        "type": "access",
    }
    expired_token = jwt.encode(payload, secret, algorithm="HS256")
    res = await client.get("/api/dashboard", headers={"Authorization": f"Bearer {expired_token}"})
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_auth_invalid_token_type_rejected(security_db_context):
    client = security_db_context["client"]
    user_a = security_db_context["user_a"]
    secret = security_db_context["secret"]

    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_a.id,
        "iat": now,
        "exp": now + timedelta(hours=1),
        "type": "refresh",  # not 'access'
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    res = await client.get("/api/dashboard", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_auth_empty_subject_rejected(security_db_context):
    client = security_db_context["client"]
    secret = security_db_context["secret"]

    now = datetime.now(timezone.utc)
    payload = {
        "sub": "",
        "iat": now,
        "exp": now + timedelta(hours=1),
        "type": "access",
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    res = await client.get("/api/dashboard", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_auth_inactive_and_unverified_user_rejected(security_db_context):
    client = security_db_context["client"]
    user_inactive = security_db_context["user_inactive"]
    user_unverified = security_db_context["user_unverified"]

    # Login attempt for inactive user must fail
    res_inactive = await client.post(
        "/api/auth/token",
        data={"username": user_inactive.username, "password": "UserA-Password-123"},
    )
    assert res_inactive.status_code == 401

    # Login attempt for unverified user must fail
    res_unverified = await client.post(
        "/api/auth/token",
        data={"username": user_unverified.username, "password": "UserA-Password-123"},
    )
    assert res_unverified.status_code == 401

    # Even with forged JWT matching their IDs, access must be denied
    token_inactive = create_access_token(user_inactive.id)
    token_unverified = create_access_token(user_unverified.id)
    assert (await client.get("/api/dashboard", headers={"Authorization": f"Bearer {token_inactive}"})).status_code == 401
    assert (await client.get("/api/dashboard", headers={"Authorization": f"Bearer {token_unverified}"})).status_code == 401


@pytest.mark.asyncio
async def test_weak_jwt_secret_fails_closed(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", "short")
    assert not _auth_configured()
    with pytest.raises(Exception):
        create_access_token("test-user")


# ---------------------------------------------------------------------------
# 2. Endpoint Protection: /api/scan & /api/analysis require authentication
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scan_and_analysis_require_authentication(security_db_context, mocker):
    client = security_db_context["client"]
    user_a = security_db_context["user_a"]

    # Unauthenticated POST /api/scan -> 401
    scan_res = await client.post("/api/scan", json={"target": "https://public.example/"})
    assert scan_res.status_code == 401

    # Unauthenticated POST /api/analysis -> 401
    analysis_res = await client.post("/api/analysis", json={})
    assert analysis_res.status_code == 401

    # Authenticated POST /api/scan works
    token_a = create_access_token(user_a.id)
    auth_headers = {"Authorization": f"Bearer {token_a}"}

    now = datetime.now(timezone.utc)
    fake_result = ScanResult(
        status=EngineStatus.COMPLETED,
        target=validate_target("https://public.example/"),
        started_at=now,
        completed_at=now,
        duration_ms=5.0,
    )
    mocker.patch("app.api.router.run_scan", mocker.AsyncMock(return_value=fake_result))

    authed_scan = await client.post("/api/scan", json={"target": "https://public.example/"}, headers=auth_headers)
    assert authed_scan.status_code == 200
    assert authed_scan.json()["status"] == "completed"

    # Authenticated POST /api/analysis works
    authed_analysis = await client.post(
        "/api/analysis",
        json={"scan": fake_result.model_dump(mode="json")},
        headers=auth_headers,
    )
    assert authed_analysis.status_code == 200
    assert "findings" in authed_analysis.json()


# ---------------------------------------------------------------------------
# 3. Rate Limiting Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_login_rate_limiting_throttles_after_limit(security_db_context, monkeypatch):
    client = security_db_context["client"]
    monkeypatch.setattr(settings, "RATE_LIMIT_LOGIN_MAX", 3)
    monkeypatch.setattr(settings, "RATE_LIMIT_LOGIN_WINDOW_SECONDS", 60)
    limiter.reset()

    # 3 attempts within limit -> 401
    for _ in range(3):
        res = await client.post("/api/auth/token", data={"username": "wrong", "password": "bad"})
        assert res.status_code == 401

    # 4th attempt -> 429 Too Many Requests
    exceeded = await client.post("/api/auth/token", data={"username": "wrong", "password": "bad"})
    assert exceeded.status_code == 429
    assert "Retry-After" in exceeded.headers
    assert exceeded.json()["detail"] == "Rate limit exceeded. Please try again later."


@pytest.mark.asyncio
async def test_concurrent_requests_cannot_bypass_rate_limit(security_db_context, monkeypatch):
    client = security_db_context["client"]
    monkeypatch.setattr(settings, "RATE_LIMIT_LOGIN_MAX", 5)
    monkeypatch.setattr(settings, "RATE_LIMIT_LOGIN_WINDOW_SECONDS", 60)
    limiter.reset()

    # Fire 15 concurrent login requests simultaneously
    tasks = [
        client.post("/api/auth/token", data={"username": f"user-{i}", "password": "bad"})
        for i in range(15)
    ]
    responses = await asyncio.gather(*tasks)

    status_codes = [r.status_code for r in responses]
    assert status_codes.count(401) == 5
    assert status_codes.count(429) == 10


@pytest.mark.asyncio
async def test_authenticated_scan_endpoint_rate_limiting(security_db_context, monkeypatch, mocker):
    client = security_db_context["client"]
    user_a = security_db_context["user_a"]
    token_a = create_access_token(user_a.id)
    auth_headers = {"Authorization": f"Bearer {token_a}"}

    monkeypatch.setattr(settings, "RATE_LIMIT_SCAN_MAX", 2)
    monkeypatch.setattr(settings, "RATE_LIMIT_SCAN_WINDOW_SECONDS", 60)
    limiter.reset()

    now = datetime.now(timezone.utc)
    fake_result = ScanResult(
        status=EngineStatus.COMPLETED,
        target=validate_target("https://public.example/"),
        started_at=now, completed_at=now, duration_ms=5.0,
    )
    mocker.patch("app.api.router.run_scan", mocker.AsyncMock(return_value=fake_result))

    # Request 1 & 2 succeed
    res1 = await client.post("/api/scan", json={"target": "https://public.example/"}, headers=auth_headers)
    res2 = await client.post("/api/scan", json={"target": "https://public.example/"}, headers=auth_headers)
    assert res1.status_code == 200
    assert res2.status_code == 200

    # Request 3 receives 429
    res3 = await client.post("/api/scan", json={"target": "https://public.example/"}, headers=auth_headers)
    assert res3.status_code == 429
    assert "Retry-After" in res3.headers


# ---------------------------------------------------------------------------
# 4. Request Protection Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_oversized_request_body_rejected_with_413(security_db_context, monkeypatch):
    client = security_db_context["client"]
    user_a = security_db_context["user_a"]
    token_a = create_access_token(user_a.id)
    auth_headers = {"Authorization": f"Bearer {token_a}"}

    # Set body limit to 100 bytes
    monkeypatch.setattr(settings, "MAX_REQUEST_BODY_SIZE", 100)

    # 500 byte payload should be rejected with 413
    large_payload = {"target": "https://public.example/", "padding": "x" * 500}
    res = await client.post("/api/scan", json=large_payload, headers=auth_headers)
    assert res.status_code == 413
    assert "413" in str(res.status_code)
    assert "Request payload exceeds" in res.text


@pytest.mark.asyncio
async def test_oversized_url_and_credentials_rejected_with_422(security_db_context):
    client = security_db_context["client"]
    user_a = security_db_context["user_a"]
    token_a = create_access_token(user_a.id)
    auth_headers = {"Authorization": f"Bearer {token_a}"}

    # Target URL exceeding 2048 characters
    huge_url = "https://public.example/" + ("a" * 2050)
    res_url = await client.post("/api/scan", json={"target": huge_url}, headers=auth_headers)
    assert res_url.status_code == 422

    # Target URL containing embedded credentials
    cred_url = "https://admin:secret@public.example/"
    res_cred = await client.post("/api/scan", json={"target": cred_url}, headers=auth_headers)
    assert res_cred.status_code == 422


@pytest.mark.asyncio
async def test_excessive_list_sizes_rejected(security_db_context):
    client = security_db_context["client"]

    # Active scan with excessive categories (> 10)
    res = await client.post(
        "/api/active-scan",
        json={"target": "https://public.example/", "categories": [f"A{i:02d}" for i in range(1, 15)]},
        headers={"X-Active-Scan-Key": "operator-active-key"},
    )
    assert res.status_code == 422


# ---------------------------------------------------------------------------
# 5. Global & Per-User Scan Concurrency Protection
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_stateless_scan_concurrency_protection(security_db_context, monkeypatch, mocker):
    client = security_db_context["client"]
    user_a = security_db_context["user_a"]
    token_a = create_access_token(user_a.id)
    auth_headers = {"Authorization": f"Bearer {token_a}"}

    monkeypatch.setattr(settings, "MAX_CONCURRENT_SCANS_PER_USER", 1)
    concurrency_manager.reset()

    scan_started = asyncio.Event()
    release_scan = asyncio.Event()

    async def blocking_scan(_target):
        scan_started.set()
        await release_scan.wait()
        now = datetime.now(timezone.utc)
        return ScanResult(
            status=EngineStatus.COMPLETED,
            target=validate_target("https://public.example/"),
            started_at=now, completed_at=now, duration_ms=1.0,
        )

    mocker.patch("app.api.router.run_scan", blocking_scan)

    # Launch first scan in background
    task1 = asyncio.create_task(
        client.post("/api/scan", json={"target": "https://public.example/"}, headers=auth_headers)
    )
    await scan_started.wait()

    # Second scan while first is in flight must receive 429
    res2 = await client.post("/api/scan", json={"target": "https://public.example/"}, headers=auth_headers)
    assert res2.status_code == 429
    assert "concurrent scans reached" in res2.json()["detail"].lower()

    # Release first scan and verify slot is cleaned up
    release_scan.set()
    res1 = await task1
    assert res1.status_code == 200

    # After cleanup, a new scan can acquire slot
    now = datetime.now(timezone.utc)
    mocker.patch("app.api.router.run_scan", mocker.AsyncMock(return_value=ScanResult(
        status=EngineStatus.COMPLETED,
        target=validate_target("https://public.example/"),
        started_at=now, completed_at=now, duration_ms=1.0,
    )))
    res3 = await client.post("/api/scan", json={"target": "https://public.example/"}, headers=auth_headers)
    assert res3.status_code == 200


@pytest.mark.asyncio
async def test_persisted_scan_concurrency_protection(security_db_context, monkeypatch):
    client = security_db_context["client"]
    factory = security_db_context["factory"]
    user_a = security_db_context["user_a"]
    token_a = create_access_token(user_a.id)
    auth_headers = {"Authorization": f"Bearer {token_a}"}

    monkeypatch.setattr(settings, "MAX_CONCURRENT_SCANS_PER_USER", 1)

    # Add an active (RUNNING) scan in database for User A
    scan_id = str(uuid.uuid4())
    async with factory() as db:
        db.add(Scan(
            id=scan_id,
            user_id=user_a.id,
            target="https://public.example/",
            mode="passive",
            status=ScanStatus.RUNNING,
            progress=50,
        ))
        await db.commit()

    # Attempt to create another persisted scan while limit is active
    res = await client.post(
        "/api/scans",
        json={"target": "https://public.example/", "mode": "passive"},
        headers=auth_headers,
    )
    assert res.status_code == 429
    assert "concurrent scans reached" in res.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 6. Authorization & IDOR Protection Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_idor_protection_user_cannot_access_other_users_scans(security_db_context):
    client = security_db_context["client"]
    factory = security_db_context["factory"]
    user_a = security_db_context["user_a"]
    user_b = security_db_context["user_b"]

    token_b = create_access_token(user_b.id)
    auth_headers_b = {"Authorization": f"Bearer {token_b}"}

    # Create a completed scan owned by User A
    scan_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    summary_data = SecuritySummary(
        risk_score=40,
        risk_level="medium",
        total_findings=0,
        total_groups=0,
        confirmed_count=0,
        indicator_count=0,
        informational_count=0,
        severity_counts={},
        category_counts={},
        top_group_ids=[],
    ).model_dump(mode="json")

    analysis_data = AnalysisResult(
        target="https://user-a.example/",
        findings=[],
        groups=[],
        summary=SecuritySummary(**summary_data),
    ).model_dump(mode="json")

    async with factory() as db:
        db.add(Scan(
            id=scan_id,
            user_id=user_a.id,
            target="https://user-a.example/",
            mode="passive",
            status=ScanStatus.COMPLETED,
            progress=100,
            result_payload={},
            analysis_payload=analysis_data,
            coverage_payload={},
            created_at=now,
            completed_at=now,
        ))
        await db.commit()

    # User B attempts to access User A's scan -> MUST receive 404 (not 403, preventing enumeration)
    assert (await client.get(f"/api/scans/{scan_id}", headers=auth_headers_b)).status_code == 404
    assert (await client.get(f"/api/scans/{scan_id}/status", headers=auth_headers_b)).status_code == 404
    assert (await client.get(f"/api/scans/{scan_id}/findings", headers=auth_headers_b)).status_code == 404
    assert (await client.get(f"/api/reports/{scan_id}", headers=auth_headers_b)).status_code == 404


# ---------------------------------------------------------------------------
# 7. Safe Target & Active Scanner Gates Preservation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_active_scan_safety_gates_preserved(security_db_context):
    client = security_db_context["client"]

    # Private IP targets fail closed
    res_private = await client.post(
        "/api/active-scan",
        json={"target": "http://127.0.0.1:8000/", "categories": ["A01"]},
        headers={"X-Active-Scan-Key": "operator-active-key"},
    )
    assert res_private.status_code == 403
    assert res_private.json()["detail"]["error"]["code"] == "TARGET_NOT_AUTHORIZED"

    # Unauthorized public hosts fail closed
    res_unauthorized = await client.post(
        "/api/active-scan",
        json={"target": "https://unauthorized.target.com/", "categories": ["A01"]},
        headers={"X-Active-Scan-Key": "operator-active-key"},
    )
    assert res_unauthorized.status_code == 403
    assert "scope" in res_unauthorized.json()["detail"]["error"]["message"]
