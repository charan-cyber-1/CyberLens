"""Step 3 through the API + database: ordering, de-duplication, unified analysis,
coverage and reports use the corrected analysis results."""

from datetime import datetime, timezone

import pytest

from app.analysis.coverage import OWASP_IDS
from app.scanner.active.models import (
    ActiveConfidence, ActiveEvidence, ActiveFinding, ActiveScanResult, CategoryAssessment,
)
from app.scanner.models import (
    DetectionType, HeaderFinding, HeaderState, OwaspFinding, ScanResult, ScanStatus as EngineStatus, Severity,
)
from app.scanner.validators.url_validator import validate_target

A05 = "A05:2021 - Security Misconfiguration"
TARGET = "https://staging.example.com/"


def _header(id, name, sev, state=HeaderState.MISSING):
    return HeaderFinding(
        id=id, title=f"Missing {name}", category="Security Headers", severity=sev, confidence="high",
        description=f"{name} description", evidence=f"{name} absent", recommendation=f"Set {name}.",
        header_name=name, state=state, owasp_category=A05,
    )


def _owasp_dup_of(h: HeaderFinding):
    return OwaspFinding(
        id="dup-" + h.id, module="a05_security_misconfiguration", owasp_category=A05, title=h.title,
        severity=h.severity, confidence=h.confidence, description=h.description, evidence=h.evidence,
        recommendation=h.recommendation, affected_component=h.header_name,
        detection_type=DetectionType.FULLY_DETECTABLE,
    )


def _placeholder(cat, module):
    return OwaspFinding(
        id="ph-" + cat, module=module, owasp_category=f"{cat}:2021 - Placeholder",
        title=f"{cat} requires active testing", severity=Severity.INFO, confidence="informational",
        description="Cannot be assessed passively.", affected_component="staging.example.com",
        detection_type=DetectionType.INFORMATIONAL,
    )


def _passive():
    now = datetime.now(timezone.utc)
    headers = [
        _header("h-info", "X-XSS-Protection", Severity.INFO, HeaderState.PRESENT),
        _header("h-low", "Referrer-Policy", Severity.LOW),
        _header("h-high", "Strict-Transport-Security", Severity.HIGH),
        _header("h-med", "X-Frame-Options", Severity.MEDIUM),
        _header("h-crit", "Content-Security-Policy", Severity.CRITICAL),
    ]
    owasp = [_owasp_dup_of(h) for h in headers if h.state == HeaderState.MISSING]
    owasp += [_placeholder("A01", "a01_broken_access_control"), _placeholder("A04", "a04_insecure_design")]
    return ScanResult(
        status=EngineStatus.COMPLETED, target=validate_target(TARGET),
        header_findings=headers, owasp_findings=owasp,
        owasp_coverage={c: "findings_reported" for c in OWASP_IDS},
        started_at=now, completed_at=now, duration_ms=5.0,
    )


def _active():
    now = datetime.now(timezone.utc)
    assessment = [CategoryAssessment(category=c, name=c, status="not_requested") for c in OWASP_IDS]
    assessment[0] = CategoryAssessment(category="A01", name="Broken Access Control", status="no_issues_observed")
    assessment[2] = CategoryAssessment(category="A03", name="Injection", status="scope_required", note="x")
    return ActiveScanResult(
        status=EngineStatus.COMPLETED, target=TARGET, hostname="staging.example.com",
        findings=[ActiveFinding(
            id="act-env", module="a05-exposed-env-file", owasp_category="A05", title="Exposed .env file",
            severity=Severity.HIGH, confidence=ActiveConfidence.CONFIRMED, description="d",
            evidence="HTTP 200 with KEY=value", recommendation="Remove the file.", affected_component="/.env",
            test_id="a05-exposed-env-file",
            evidence_detail=ActiveEvidence(test_id="a05-exposed-env-file", endpoint=TARGET + ".env",
                                           observed_behavior="seen", captured_at=now),
        )],
        owasp_assessment=assessment, started_at=now, completed_at=now, duration_ms=3.0,
    )


async def _run_passive(client, mocker):
    async def fake(_t):
        return _passive()
    mocker.patch("app.services.scan_jobs.run_scan", fake)
    r = await client.post("/api/scans", json={"target": TARGET})
    assert r.status_code == 202, r.text
    return r.json()["id"]


async def _run_active(client, mocker):
    async def fake(self, _r):
        return _active()
    mocker.patch("app.services.scan_jobs.ActiveTestEngine.run", fake)
    r = await client.post("/api/scans", json={"target": TARGET, "mode": "active", "categories": ["A01", "A05"]})
    assert r.status_code == 202, r.text
    return r.json()["id"]


@pytest.fixture
def authorized(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "staging.example.com")


@pytest.mark.asyncio
async def test_persisted_findings_are_deduplicated_and_ordered_by_severity(phase7_context, mocker):
    client, _, _ = phase7_context
    scan_id = await _run_passive(client, mocker)

    page = (await client.get(f"/api/scans/{scan_id}/findings?limit=100")).json()
    severities = [f["severity"] for f in page["items"]]
    assert severities == sorted(severities, key=["critical", "high", "medium", "low", "info"].index)
    assert severities[:4] == ["critical", "high", "medium", "low"]  # not alphabetical (high, info, low...)
    titles = [f["title"] for f in page["items"]]
    assert len(titles) == len(set(titles))  # 4 header/A05 duplicate pairs stored once each
    assert page["total"] == 4 + 1 + 2       # 4 issues + 1 present-header note + 2 placeholder notes

    summary = (await client.get("/api/dashboard/summary")).json()
    assert summary["severity_distribution"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 3}

    detail = (await client.get(f"/api/scans/{scan_id}")).json()
    assert detail["analysis"]["summary"]["duplicates_merged"] == 4
    assert detail["analysis"]["findings"][0]["severity"] == "critical"


@pytest.mark.asyncio
async def test_dashboard_coverage_does_not_count_placeholders_as_assessed(phase7_context, mocker):
    client, _, _ = phase7_context
    scan_id = await _run_passive(client, mocker)
    stored = (await client.get(f"/api/scans/{scan_id}")).json()["owasp_coverage"]
    assert stored["A01"] == "not_testable" and stored["A04"] == "not_testable"
    assert stored["A05"] == "findings_reported"

    items = {i["category"]: i for i in (await client.get("/api/dashboard/owasp")).json()["items"]}
    assert items["A01"]["scans_assessed"] == 0 and items["A01"]["status_counts"] == {"not_testable": 1}
    assert items["A01"]["finding_count"] == 0        # an informational placeholder is not a finding
    assert items["A05"]["scans_assessed"] == 1 and items["A05"]["finding_count"] == 4


@pytest.mark.asyncio
async def test_active_scan_after_passive_produces_one_unified_analysis(phase7_context, mocker, authorized):
    client, _, _ = phase7_context
    await _run_passive(client, mocker)
    active_id = await _run_active(client, mocker)

    detail = (await client.get(f"/api/scans/{active_id}")).json()
    analysis = detail["analysis"]
    assert detail["mode"] == "active" and detail["result"]["findings"][0]["test_id"] == "a05-exposed-env-file"
    assert analysis["sources_used"] == ["passive", "active"]
    assert {f["source"] for f in analysis["findings"]} == {"passive", "active"}
    assert any("Combined with the passive scan" in n for n in analysis["summary"]["notes"])
    assert analysis["summary"]["duplicates_merged"] == 4
    # Coverage is the union: active assessed A01, scope-required A03 is not a pass, A05 assessed.
    cov = detail["owasp_coverage"]
    assert cov["A01"] == "no_issues_observed" and cov["A03"] == "scope_required"
    assert cov["A05"] in {"confirmed", "findings_reported"}
    assert "A01" in analysis["summary"]["assessed_categories"] and "A03" in analysis["summary"]["unassessed_categories"]

    items = (await client.get(f"/api/scans/{active_id}/findings?limit=100")).json()["items"]
    assert items[0]["severity"] == "critical"
    env = next(f for f in items if f["title"] == "Exposed .env file")
    assert env["verified"] is True and env["recommendation"] == "Remove the file."


@pytest.mark.asyncio
async def test_scans_of_a_different_origin_are_not_combined(phase7_context, mocker, monkeypatch):
    from app.core.config import settings
    client, _, _ = phase7_context
    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "other.example.com")
    await _run_passive(client, mocker)

    other = _active().model_copy(update={"target": "https://other.example.com/", "hostname": "other.example.com"})

    async def fake(self, _r):
        return other
    mocker.patch("app.services.scan_jobs.ActiveTestEngine.run", fake)
    r = await client.post("/api/scans", json={"target": "https://other.example.com/", "mode": "active",
                                              "categories": ["A05"]})
    analysis = (await client.get(f"/api/scans/{r.json()['id']}")).json()["analysis"]
    assert analysis["sources_used"] == ["active"]
    assert not any("Combined with" in n for n in analysis["summary"]["notes"])


@pytest.mark.asyncio
async def test_reports_use_corrected_analysis(phase7_context, mocker, authorized):
    client, _, _ = phase7_context
    await _run_passive(client, mocker)
    active_id = await _run_active(client, mocker)

    report = (await client.get(f"/api/reports/{active_id}?format=json")).json()
    assert report["analysis"]["findings"][0]["severity"] == "critical"
    assert report["owasp_coverage"]["A03"] == "scope_required"
    assert report["analysis"]["summary"]["risk_score"] == (await client.get("/api/dashboard/summary")).json()["latest_risk_score"]

    html = (await client.get(f"/api/reports/{active_id}?format=html")).text
    assert "OWASP Top 10 coverage" in html and "Not assessed" in html and "duplicate(s) merged" in html
    assert html.index("CRITICAL") < html.index("HIGH") < html.index("MEDIUM") < html.index("LOW")
    assert html.count("Missing Content-Security-Policy") == 1  # listed once, not twice
