from fastapi.testclient import TestClient

from app.main import app


def test_configured_frontend_origin_passes_cors_preflight():
    client = TestClient(app)

    response = client.options(
        "/api/analysis",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,x-active-scan-key",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert "POST" in response.headers["access-control-allow-methods"]
    assert "x-active-scan-key" in response.headers["access-control-allow-headers"].lower()


def test_active_scan_fails_closed_when_no_key_is_configured(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ACTIVE_SCAN_API_KEY", "")
    response = TestClient(app).post("/api/active-scan", json={"target": "https://staging.example.com", "categories": ["A05"]})
    assert response.status_code == 503
    assert response.json()["detail"]["error"]["code"] == "ACTIVE_SCAN_NOT_CONFIGURED"


def test_active_scan_requires_valid_key_and_scope(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ACTIVE_SCAN_API_KEY", "unit-test-secret")
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "staging.example.com")
    client = TestClient(app)
    payload = {"target": "https://staging.example.com", "categories": ["A02"]}
    assert client.post("/api/active-scan", json=payload).status_code == 401
    assert client.post("/api/active-scan", json=payload, headers={"X-Active-Scan-Key": "wrong"}).status_code == 401
    denied = client.post(
        "/api/active-scan",
        json={"target": "https://other.example.com", "categories": ["A02"]},
        headers={"X-Active-Scan-Key": "unit-test-secret"},
    )
    assert denied.status_code == 403


def test_required_phase6_health_endpoint_and_deferred_routes():
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/api/health").status_code == 404
    # Phase 7 routes are mounted and fail closed until JWT is configured.
    assert client.get("/api/dashboard").status_code == 503
    assert client.get("/api/dashboard/summary").status_code == 503


def test_unconfigured_frontend_origin_is_not_allowed_by_cors():
    client = TestClient(app)

    response = client.get("/health", headers={"Origin": "https://untrusted.example"})

    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers
