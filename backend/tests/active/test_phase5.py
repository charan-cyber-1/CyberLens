import pytest

from app.core.config import settings
from app.scanner.active.assessment import OWASP_NAMES
from app.scanner.active.engine import ActiveTestEngine
from app.scanner.active.models import ActiveConfidence
from app.scanner.active.schemas import ActiveScanRequest, LimitsSpec

_LIMITS = LimitsSpec(max_requests=10, timeout_seconds=1, rate_limit=20)


def _req(**kw):
    return ActiveScanRequest(target="http://staging.example.com/", limits=_LIMITS, **kw)


def _by_cat(result):
    return {a.category: a for a in result.owasp_assessment}


@pytest.mark.asyncio
async def test_assessment_covers_a01_to_a10(mocker):
    from app.scanner.active.checks.a05.exposed_env_file import ExposedEnvFileCheck
    mocker.patch.object(ExposedEnvFileCheck, "run", return_value=None)
    result = await ActiveTestEngine().run(_req(categories=["A02", "A05"]))
    cats = _by_cat(result)
    assert list(cats) == list(OWASP_NAMES)
    assert cats["A02"].status == "not_testable"
    assert cats["A05"].status in {"no_issues_observed", "incomplete"}
    assert cats["A01"].status == "not_requested"


@pytest.mark.asyncio
async def test_sensitive_categories_require_operator_scope(monkeypatch):
    monkeypatch.setattr(settings, "ACTIVE_SCAN_SENSITIVE_HOSTS", "")
    result = await ActiveTestEngine().run(_req(categories=["A07", "A10"]))
    assert set(result.scope_required_categories) == {"A07", "A10"}
    assert result.tested_categories == []
    assert _by_cat(result)["A07"].status == "scope_required"


@pytest.mark.asyncio
async def test_sensitive_categories_run_with_scope(monkeypatch, mocker):
    from app.scanner.active.checks.a07.insecure_session_cookie import InsecureSessionCookieCheck
    mocker.patch.object(InsecureSessionCookieCheck, "run", return_value=None)
    monkeypatch.setattr(settings, "ACTIVE_SCAN_SENSITIVE_HOSTS", "staging.example.com")
    result = await ActiveTestEngine().run(_req(categories=["A07"]))
    assert result.scope_required_categories == {}
    assert result.tested_categories == ["A07"]


@pytest.mark.asyncio
async def test_disabled_and_allowlisted_tests_do_not_run():
    result = await ActiveTestEngine().run(
        _req(categories=["A05"], disabled_tests=["a05-exposed-env-file"])
    )
    assert result.tested_categories == []
    assert result.disabled_tests == ["a05-exposed-env-file"]
    assert _by_cat(result)["A05"].status == "disabled"

    result = await ActiveTestEngine().run(
        _req(categories=["A05"], enabled_tests=["something-else"])
    )
    assert result.disabled_tests == ["a05-exposed-env-file"]


@pytest.mark.asyncio
async def test_operator_kill_switch(monkeypatch):
    monkeypatch.setattr(settings, "ACTIVE_SCAN_DISABLED_TESTS", "a05-exposed-env-file")
    result = await ActiveTestEngine().run(_req(categories=["A05"]))
    assert result.tested_categories == []


@pytest.mark.asyncio
async def test_indicator_vs_confirmed_classification(mocker):
    from app.scanner.active.checks.a05.exposed_env_file import ExposedEnvFileCheck
    from app.scanner.active.models import ActiveFinding, Severity

    def make(conf):
        return ActiveFinding(
            id="f1", module="a05-exposed-env-file", owasp_category="A05", title="t",
            severity=Severity.LOW, confidence=conf, description="d", test_id="a05-exposed-env-file",
        )

    for conf, cls, status in [
        (ActiveConfidence.CONFIRMED, "confirmed", "confirmed"),
        (ActiveConfidence.POTENTIAL, "indicator", "indicator"),
    ]:
        async def fake(self, context, _f=make(conf)):
            return _f

        mocker.patch.object(ExposedEnvFileCheck, "run", fake)
        result = await ActiveTestEngine().run(_req(categories=["A05"]))
        assert result.findings[0].finding_class == cls
        assert _by_cat(result)["A05"].status == status
        assert result.model_dump(mode="json")["findings"][0]["finding_class"] == cls
