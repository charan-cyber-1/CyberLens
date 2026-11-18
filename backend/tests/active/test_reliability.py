"""
Step 2 (scan reliability), active engine. The autouse fixture in conftest.py
replaces the HTTP client with one that raises httpx.ConnectError, so no real
network access happens here.
"""

import httpx
import pytest

from app.core.config import settings
from app.scanner.active.checks.a05.exposed_env_file import ExposedEnvFileCheck
from app.scanner.active.checks.a07.insecure_session_cookie import InsecureSessionCookieCheck
from app.scanner.active.engine import ActiveTestEngine
from app.scanner.active.models import ActiveConfidence, ActiveFinding, Severity
from app.scanner.active.rate_limit import RequestBudgetExceededError
from app.scanner.active.schemas import ActiveScanRequest, LimitsSpec

_LIMITS = LimitsSpec(max_requests=10, timeout_seconds=1, rate_limit=20)


def _req(categories):
    return ActiveScanRequest(target="http://staging.example.com/", categories=categories, limits=_LIMITS)


def _finding():
    return ActiveFinding(
        id="f1", module="a07-insecure-session-cookie", owasp_category="A07", title="Cookie flags",
        severity=Severity.LOW, confidence=ActiveConfidence.CONFIRMED, description="d",
        test_id="a07-insecure-session-cookie",
    )


@pytest.mark.asyncio
async def test_connection_failures_are_errors_not_clean_passes():
    result = await ActiveTestEngine().run(_req(["A05"]))

    assert result.status.value == "failed"
    assert [e.module for e in result.module_errors] == ["a05-exposed-env-file"]
    assert "ConnectError" in result.module_errors[0].message
    a05 = {a.category: a for a in result.owasp_assessment}["A05"]
    assert a05.status == "incomplete"  # never "no_issues_observed"
    assert a05.checks_errored == ["a05-exposed-env-file"]
    assert any("did not complete" in text for text in result.limitations)


@pytest.mark.asyncio
async def test_timeout_is_reported_with_a_readable_message(monkeypatch):
    async def timeout(self, context):
        raise httpx.ReadTimeout("")

    monkeypatch.setattr(ExposedEnvFileCheck, "run", timeout)

    result = await ActiveTestEngine().run(_req(["A05"]))

    assert result.module_errors[0].message == "ReadTimeout"
    assert result.status.value == "failed"


@pytest.mark.asyncio
async def test_findings_survive_when_another_check_fails(monkeypatch):
    monkeypatch.setattr(settings, "ACTIVE_SCAN_SENSITIVE_HOSTS", "staging.example.com")

    async def boom(self, context):
        raise httpx.ConnectTimeout("")

    async def found(self, context):
        return _finding()

    monkeypatch.setattr(ExposedEnvFileCheck, "run", boom)
    monkeypatch.setattr(InsecureSessionCookieCheck, "run", found)

    result = await ActiveTestEngine().run(_req(["A05", "A07"]))

    assert result.status.value == "partial"
    assert [f.id for f in result.findings] == ["f1"]
    assert [e.module for e in result.module_errors] == ["a05-exposed-env-file"]


@pytest.mark.asyncio
async def test_clean_run_is_completed_with_no_errors(monkeypatch):
    async def nothing(self, context):
        return None

    monkeypatch.setattr(ExposedEnvFileCheck, "run", nothing)

    result = await ActiveTestEngine().run(_req(["A05"]))

    assert result.status.value == "completed"
    assert result.module_errors == []
    assert any("not proof" in text for text in result.limitations)


@pytest.mark.asyncio
async def test_budget_exhaustion_is_reported_as_a_limitation(monkeypatch):
    monkeypatch.setattr(settings, "ACTIVE_SCAN_SENSITIVE_HOSTS", "staging.example.com")

    async def exhausted(self, context):
        raise RequestBudgetExceededError("request budget used up")

    monkeypatch.setattr(ExposedEnvFileCheck, "run", exhausted)
    monkeypatch.setattr(InsecureSessionCookieCheck, "run", exhausted)

    result = await ActiveTestEngine().run(_req(["A05", "A07"]))

    assert any("budget" in text.lower() for text in result.limitations)
    assert any("never ran" in text for text in result.limitations)
    assert len(result.module_errors) == 1  # the scan stopped at the first exhausted check


@pytest.mark.asyncio
async def test_not_testable_categories_appear_in_limitations():
    result = await ActiveTestEngine().run(_req(["A02"]))

    assert any(text.startswith("A02 cannot be tested actively") for text in result.limitations)
    assert result.status.value == "completed"  # nothing was attempted, so nothing failed
