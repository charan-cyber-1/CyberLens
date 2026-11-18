from datetime import datetime, timezone

import pytest

from app.analysis.engine import ScanTargetMismatchError, analyze
from app.scanner.active.models import (
    ActiveConfidence, ActiveEvidence, ActiveFinding, ActiveScanResult, Severity as ASev,
)
from app.scanner.models import (
    DetectionType, HeaderFinding, HeaderState, OwaspFinding, ScanResult, ScanStatus,
    Severity, ValidatedTarget,
)

NOW = datetime.now(timezone.utc)


def _scan(headers=(), owasp=()):
    return ScanResult(
        status=ScanStatus.COMPLETED,
        target=ValidatedTarget(raw_input="x", normalized_url="http://t/", scheme="http",
                               hostname="t", port=80, is_https=False),
        header_findings=list(headers), owasp_findings=list(owasp),
        started_at=NOW, completed_at=NOW, duration_ms=1.0,
    )


def _header(sev=Severity.MEDIUM, state=HeaderState.MISSING, name="X-Frame-Options"):
    return HeaderFinding(
        id="h1", title=f"Missing {name}", category="Security Headers", severity=sev,
        confidence="high", description="d", evidence="absent", header_name=name,
        state=state, owasp_category="A05:2021 - Security Misconfiguration",
    )


def _active(conf=ActiveConfidence.CONFIRMED, sev=ASev.HIGH, component="X-Frame-Options"):
    return ActiveFinding(
        id="a1", module="a05-x", owasp_category="A05:2021 - Security Misconfiguration",
        title="Active A05", severity=sev, confidence=conf, description="d",
        affected_component=component, test_id="a05-x",
        evidence_detail=ActiveEvidence(test_id="a05-x", endpoint="http://t/",
                                       observed_behavior="seen", captured_at=NOW),
    )


def _active_result(*findings):
    return ActiveScanResult.model_construct(target="http://t/", findings=list(findings))


def test_normalization_and_traceability():
    res = analyze(_scan(headers=[_header()]), _active_result(_active()))
    ids = {f.id for f in res.findings}
    assert ids == {"passive:h1", "active:a1"}
    act = next(f for f in res.findings if f.source == "active")
    assert act.owasp_category == "A05"
    assert act.evidence[0].test_id == "a05-x" and act.evidence[0].detail["observed_behavior"] == "seen"
    assert act.finding_class == "confirmed"
    # every group/summary id resolves to a real finding/group
    assert all(i in ids for g in res.groups for i in g.finding_ids)
    assert set(res.summary.top_group_ids) <= {g.id for g in res.groups}


def test_correlation_boosts_confidence_only_with_same_component():
    res = analyze(_scan(headers=[_header()]), _active_result(_active(ActiveConfidence.POTENTIAL)))
    assert len(res.groups) == 1 and res.groups[0].corroborated
    assert res.groups[0].confidence_score == 0.99  # max(0.9, 0.5) + 0.15, capped at 0.99


def test_no_boost_for_different_components():
    res = analyze(_scan(headers=[_header()]), _active_result(_active(component="/admin")))
    assert len(res.groups) == 2 and not any(g.corroborated for g in res.groups)


def test_risk_score_weights_confidence_and_severity():
    low = analyze(_scan(headers=[_header(Severity.LOW)]))
    high = analyze(_scan(), _active_result(_active(ActiveConfidence.CONFIRMED, ASev.CRITICAL)))
    indicator = analyze(_scan(), _active_result(_active(ActiveConfidence.POTENTIAL, ASev.CRITICAL)))
    assert 0 <= low.summary.risk_score < indicator.summary.risk_score < high.summary.risk_score <= 100
    assert high.summary.confirmed_count == 1 and indicator.summary.indicator_count == 1


def test_empty_and_info_only_is_minimal():
    res = analyze(_scan(headers=[_header(Severity.INFO, HeaderState.PRESENT)]))
    assert res.summary.risk_score == 0 and res.summary.risk_level == "minimal"
    assert res.summary.informational_count == 1


def test_owasp_finding_detection_type_drives_confidence():
    f = OwaspFinding(id="o1", module="a02", owasp_category="A02:2021", title="t",
                     severity=Severity.HIGH, confidence="high", description="d", evidence="seen",
                     detection_type=DetectionType.PARTIAL, affected_component="t")
    res = analyze(_scan(owasp=[f]))
    assert res.findings[0].finding_class == "indicator" and res.findings[0].confidence == "medium"


def test_passive_and_active_results_from_different_origins_are_rejected():
    active = _active_result(_active())
    active.target = "https://other.example/"

    with pytest.raises(ScanTargetMismatchError, match="same origin"):
        analyze(_scan(), active)
