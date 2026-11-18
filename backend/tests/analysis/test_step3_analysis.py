"""Step 3: duplicate merging, severity ordering, confidence, risk, OWASP coverage,
combined passive+active analysis and finding completeness."""

from datetime import datetime, timezone


from app.analysis.coverage import (
    OWASP_IDS, active_coverage, is_assessed, merge_coverage, passive_coverage,
)
from app.analysis.engine import analyze, merge_duplicates, sort_findings
from app.analysis.normalizer import (
    category_for, normalize_active_finding, normalize_header_finding,
    normalize_owasp_finding, score_confidence,
)
from app.scanner.active.models import (
    ActiveConfidence, ActiveEvidence, ActiveFinding, ActiveScanResult, CategoryAssessment,
    Severity as ASev,
)
from app.scanner.models import (
    DetectionType, HeaderFinding, HeaderState, OwaspFinding, ScanResult, ScanStatus,
    Severity, TechConfidence, TechnologyDetection, ValidatedTarget, WebsiteInfo,
)

NOW = datetime.now(timezone.utc)
A05 = "A05:2021 - Security Misconfiguration"


# ----------------------------------------------------------------- builders
def scan(headers=(), owasp=(), coverage=None, technologies=()):
    return ScanResult(
        status=ScanStatus.COMPLETED,
        target=ValidatedTarget(raw_input="x", normalized_url="https://t/", scheme="https",
                               hostname="t", port=443, is_https=True),
        website_info=WebsiteInfo(domain="t", technologies=list(technologies)),
        header_findings=list(headers), owasp_findings=list(owasp),
        owasp_coverage=coverage or {},
        started_at=NOW, completed_at=NOW, duration_ms=1.0,
    )


def header(id="h1", name="Content-Security-Policy", sev=Severity.MEDIUM, state=HeaderState.MISSING,
           evidence="Response does not contain the header.", rec="Add the header."):
    return HeaderFinding(
        id=id, title=f"Missing {name}", category="Security Headers", severity=sev,
        confidence="high", description="desc", evidence=evidence, recommendation=rec,
        header_name=name, state=state, owasp_category=A05,
    )


def owasp(id="o1", module="a05_security_misconfiguration", cat=A05, title="Missing Content-Security-Policy",
          sev=Severity.MEDIUM, conf="high", det=DetectionType.FULLY_DETECTABLE, comp="Content-Security-Policy",
          evidence="Response does not contain the header.", rec="Add the header."):
    return OwaspFinding(id=id, module=module, owasp_category=cat, title=title, severity=sev,
                        confidence=conf, description="desc", evidence=evidence, recommendation=rec,
                        affected_component=comp, detection_type=det)


def active(id="a1", conf=ActiveConfidence.CONFIRMED, sev=ASev.HIGH, title="Exposed .env file",
           comp="/.env", evidence="HTTP 200 with KEY=value lines", detail=True, rec="Remove it.", cat="A05",
           module="a05-exposed-env-file"):
    return ActiveFinding(
        id=id, module=module, owasp_category=cat, title=title, severity=sev, confidence=conf,
        description="d", evidence=evidence, recommendation=rec, affected_component=comp, test_id=module,
        evidence_detail=ActiveEvidence(test_id=module, endpoint="https://t/.env",
                                       observed_behavior="seen", captured_at=NOW) if detail else None,
    )


def active_result(*findings, assessment=None):
    return ActiveScanResult.model_construct(
        target="https://t/", findings=list(findings), owasp_assessment=assessment or [])


# ------------------------------------------------- 1. duplicate detection
def test_header_and_a05_module_duplicates_are_merged_into_one_finding():
    res = analyze(scan(headers=[header()], owasp=[owasp()]))
    csp = [f for f in res.findings if "Content-Security-Policy" in f.title]
    assert len(csp) == 1
    assert len(csp[0].merged_ids) == 1
    assert {ref.module for ref in csp[0].evidence} == {"http_headers", "a05_security_misconfiguration"}
    assert res.summary.duplicates_merged == 1
    assert res.summary.total_findings == 1


def test_merge_keeps_highest_severity_and_confidence_and_fills_gaps_without_inventing():
    hi = normalize_owasp_finding(owasp(id="x", sev=Severity.HIGH, rec=None))
    lo = normalize_owasp_finding(owasp(id="y", sev=Severity.LOW, rec="Fix it."))
    [merged] = merge_duplicates([lo, hi])
    assert merged.severity == "high"
    assert merged.recommendation == "Fix it."  # taken from a member that really had one
    # nothing available anywhere -> stays None, never invented
    [bare] = merge_duplicates([normalize_owasp_finding(owasp(id="p", rec=None)),
                               normalize_owasp_finding(owasp(id="q", rec=None))])
    assert bare.recommendation is None


def test_different_components_or_titles_are_not_merged():
    res = analyze(scan(headers=[header("h1", "Content-Security-Policy"), header("h2", "X-Frame-Options")]))
    assert len(res.findings) == 2 and res.summary.duplicates_merged == 0


def test_duplicate_detection_ignores_case_and_punctuation():
    a = normalize_owasp_finding(owasp(id="a", title="Missing  X-Frame-Options", comp="X-Frame-Options"))
    b = normalize_owasp_finding(owasp(id="b", title="missing x-frame-options.", comp="x-frame-options "))
    assert len(merge_duplicates([a, b])) == 1


def test_same_module_overlap_is_not_independent_corroboration():
    res = analyze(scan(headers=[header()], owasp=[owasp()]))
    assert res.findings[0].verified is False and res.groups[0].corroborated is False


def test_cross_source_duplicate_is_merged_and_verified():
    p = owasp(id="p", title="Exposed .env file", comp="/.env", cat="A05:2021", module="a05_x")
    res = analyze(scan(owasp=[p]), active_result(active()))
    [f] = [f for f in res.findings if f.title == "Exposed .env file"]
    assert f.sources == ["active", "passive"] and f.verified and len(f.merged_ids) == 1


# ---------------------------------------------------- 2. severity ordering
def test_findings_are_sorted_critical_to_informational():
    findings = [
        header("i", "X-XSS-Protection", Severity.INFO, HeaderState.PRESENT),
        header("l", "Referrer-Policy", Severity.LOW),
        header("m", "X-Frame-Options", Severity.MEDIUM),
        header("c", "Strict-Transport-Security", Severity.CRITICAL),
        header("h", "Permissions-Policy", Severity.HIGH),
    ]
    res = analyze(scan(headers=findings))
    assert [f.severity for f in res.findings] == ["critical", "high", "medium", "low", "info"]
    assert [g.severity for g in res.groups] == ["critical", "high", "medium", "low", "info"]
    assert list(res.summary.severity_counts) == ["critical", "high", "medium", "low", "info"]
    assert res.groups[0].id == "grp-001" and res.summary.top_group_ids[0] == "grp-001"


def test_sort_is_deterministic_and_breaks_ties_by_confidence():
    weak = normalize_owasp_finding(owasp(id="w", title="Weak one", det=DetectionType.PARTIAL, comp="a"))
    strong = normalize_owasp_finding(owasp(id="s", title="Strong one", det=DetectionType.FULLY_DETECTABLE, comp="b"))
    assert [f.id for f in sort_findings([weak, strong])] == [strong.id, weak.id]
    assert sort_findings([weak, strong]) == sort_findings([strong, weak])


# --------------------------------------------------- 3. confidence scoring
def test_confidence_uses_own_confidence_evidence_and_not_testable():
    assert score_confidence(0.85, "high", True) > score_confidence(0.85, "medium", True) > score_confidence(0.85, "low", True)
    assert score_confidence(0.85, "high", False) < score_confidence(0.85, "high", True)
    assert score_confidence(0.0, "high", True) == 0.0
    assert score_confidence(0.99, "high", True) <= 0.99


def test_passive_finding_confidence_reflects_its_own_label_and_evidence():
    strong = normalize_owasp_finding(owasp(conf="high"))
    unsure = normalize_owasp_finding(owasp(conf="low"))
    bare = normalize_owasp_finding(owasp(conf="high", evidence=None))
    assert strong.confidence_score > unsure.confidence_score
    assert strong.confidence_score > bare.confidence_score


def test_active_confirmed_needs_evidence_to_count_as_verified():
    ok = normalize_active_finding(active())
    assert ok.finding_class == "confirmed" and ok.verified and ok.confidence == "confirmed"
    bare = normalize_active_finding(active(evidence=None, detail=False))
    assert not bare.verified and bare.finding_class == "indicator" and bare.confidence_score < ok.confidence_score
    assert normalize_active_finding(active(conf=ActiveConfidence.NOT_TESTABLE)).confidence == "not_testable"


def test_header_observation_vs_informational_confidence():
    missing = normalize_header_finding(header())
    present = normalize_header_finding(header(sev=Severity.INFO, state=HeaderState.PRESENT))
    assert missing.confidence_score > present.confidence_score
    assert present.finding_class == "informational"


# ------------------------------------------------------ 4. risk calculation
def test_duplicates_do_not_raise_the_risk_score():
    single = analyze(scan(headers=[header()]))
    doubled = analyze(scan(headers=[header()], owasp=[owasp()]))
    assert doubled.summary.risk_score == single.summary.risk_score > 0
    assert doubled.summary.total_findings == single.summary.total_findings == 1


def test_group_risk_does_not_borrow_confidence_from_a_weaker_severity_member():
    # HIGH but only potential, plus LOW but confirmed, on the same component.
    res = analyze(scan(), active_result(
        active("a1", ActiveConfidence.POTENTIAL, ASev.HIGH, "Possible issue", "/x"),
        active("a2", ActiveConfidence.CONFIRMED, ASev.LOW, "Confirmed minor", "/x"),
    ))
    assert len(res.groups) == 1
    only_high_potential = analyze(scan(), active_result(
        active("a1", ActiveConfidence.POTENTIAL, ASev.HIGH, "Possible issue", "/x")))
    assert res.summary.risk_score == only_high_potential.summary.risk_score  # 0.20 x 0.5, not 0.20 x 0.95


def test_info_only_and_empty_scans_score_zero_and_score_is_bounded():
    assert analyze(scan()).summary.risk_score == 0
    many = [active(f"a{i}", sev=ASev.CRITICAL, title=f"c{i}", comp=f"/p{i}") for i in range(30)]
    assert analyze(scan(), active_result(*many)).summary.risk_score <= 100


# ------------------------------------------------------ 5. OWASP coverage
ALL_REPORTED = {c: "findings_reported" for c in OWASP_IDS}


def test_placeholder_categories_are_not_counted_as_assessed():
    cov = passive_coverage(scan(headers=[header()], owasp=[owasp()], coverage=dict(ALL_REPORTED),
                                technologies=[TechnologyDetection(name="nginx/1.25", category="web_server",
                                                                  confidence=TechConfidence.DETECTED, evidence="e")]))
    for cat in ("A01", "A03", "A04", "A07", "A09", "A10"):
        assert cov[cat] == "not_testable" and not is_assessed(cov[cat])
    assert cov["A05"] == "findings_reported" and is_assessed(cov["A05"])


def test_category_with_only_informational_notes_is_assessed_without_findings():
    info = owasp(sev=Severity.INFO, title="No misconfiguration observed")
    cov = passive_coverage(scan(owasp=[info], coverage=dict(ALL_REPORTED)))
    assert cov["A05"] == "assessed_no_findings"


def test_a06_without_disclosed_versions_is_not_assessed():
    assert passive_coverage(scan(coverage=dict(ALL_REPORTED)))["A06"] == "not_assessed"


def test_scanner_reported_errors_stay_not_assessed():
    cov = passive_coverage(scan(coverage={**ALL_REPORTED, "A02": "module_error", "A05": "not_assessed"}))
    assert not is_assessed(cov["A02"]) and not is_assessed(cov["A05"])


def test_only_real_checks_count_as_assessed():
    for ok in ("confirmed", "indicator", "no_issues_observed", "findings_reported", "assessed_no_findings"):
        assert is_assessed(ok)
    for bad in ("not_testable", "scope_required", "disabled", "not_implemented", "incomplete",
                "module_error", "not_assessed", "not_requested", "not_reported", None):
        assert not is_assessed(bad)


def test_analysis_summary_lists_unassessed_categories_and_note():
    res = analyze(scan(headers=[header()], coverage=dict(ALL_REPORTED)))
    s = res.summary
    assert "A05" in s.assessed_categories and "A01" in s.unassessed_categories
    assert set(s.assessed_categories) | set(s.unassessed_categories) == set(OWASP_IDS)
    assert any("not assessed" in n.lower() and "A01" in n for n in s.notes)


def test_active_coverage_from_assessment_and_fallback():
    a = [CategoryAssessment(category=c, name=c, status="not_requested") for c in OWASP_IDS]
    a[0] = CategoryAssessment(category="A01", name="x", status="scope_required")
    a[4] = CategoryAssessment(category="A05", name="x", status="no_issues_observed")
    cov = active_coverage(active_result(assessment=a))
    assert cov["A01"] == "scope_required" and cov["A05"] == "no_issues_observed"
    derived = active_coverage(active_result(active()))  # no assessment recorded
    assert derived["A05"] == "confirmed" and derived["A01"] == "not_reported"


# ---------------------------------------------- 6. combined passive + active
def test_combined_analysis_unifies_findings_coverage_and_sources():
    a = [CategoryAssessment(category=c, name=c, status="not_requested") for c in OWASP_IDS]
    a[0] = CategoryAssessment(category="A01", name="x", status="no_issues_observed")
    passive = scan(headers=[header()], owasp=[owasp()], coverage=dict(ALL_REPORTED))
    res = analyze(passive, active_result(active(), assessment=a))
    assert res.sources_used == ["passive", "active"]
    assert {f.source for f in res.findings} == {"passive", "active"}
    assert res.summary.duplicates_merged == 1  # header + A05 module merged, active kept separate
    assert res.owasp_coverage["A01"] == "no_issues_observed"  # active covers what passive cannot
    assert res.owasp_coverage["A05"] in {"confirmed", "indicator", "findings_reported"}
    assert "A01" in res.summary.assessed_categories


def test_combined_risk_is_not_the_sum_of_separate_runs_for_the_same_component():
    p = scan(headers=[header(name="/.env", sev=Severity.HIGH)])
    a = active_result(active(sev=ASev.HIGH, comp="/.env", title="Exposed .env file"))
    both = analyze(p, a)
    assert len(both.groups) == 1 and both.groups[0].corroborated
    alone = [analyze(p).summary.risk_score, analyze(scan(), a).summary.risk_score]
    summed = round(100 * (1 - (1 - alone[0] / 100) * (1 - alone[1] / 100)))
    assert both.summary.risk_score < summed  # one corroborated issue, counted once
    assert both.summary.risk_score >= max(alone)


def test_merge_coverage_prefers_assessment_then_explains_gaps():
    merged = merge_coverage({"A01": "not_testable", "A05": "findings_reported", "A06": "not_assessed"},
                            {"A01": "confirmed", "A05": "no_issues_observed", "A06": "scope_required"})
    assert merged["A01"] == "confirmed"
    assert merged["A05"] == "findings_reported"      # passive found issues: keep the more informative status
    assert merged["A06"] == "scope_required"          # not assessed, most explanatory reason
    assert merged["A02"] == "not_reported"


# ------------------------------------------------------ 7. completeness
def test_every_finding_carries_severity_confidence_category_and_evidence_list():
    res = analyze(scan(headers=[header()], owasp=[owasp(id="z", title="Other", comp="o")]),
                  active_result(active()))
    for f in res.findings:
        assert f.severity in {"critical", "high", "medium", "low", "info"}
        assert f.confidence and 0.0 <= f.confidence_score <= 1.0
        assert f.owasp_category in set(OWASP_IDS)
        assert f.evidence and f.recommendation


def test_category_falls_back_to_module_id_but_is_never_guessed():
    assert category_for(None, "a05-exposed-env-file") == "A05"
    assert category_for("garbage", "a10_ssrf") == "A10"
    assert category_for(None, "ssl_analyzer") is None
    f = normalize_owasp_finding(owasp(cat="Misc", module="a03_injection"))
    assert f.owasp_category == "A03"


def test_missing_recommendation_and_evidence_are_left_empty_not_invented():
    f = normalize_owasp_finding(owasp(rec=None, evidence=None))
    assert f.recommendation is None and f.evidence[0].summary is None


def test_old_stored_findings_still_validate_with_new_defaults():
    from app.analysis.models import NormalizedFinding
    old = {"id": "passive:1", "source": "passive", "owasp_category": "A05", "title": "t", "severity": "low",
           "confidence": "high", "confidence_score": 0.9, "finding_class": "indicator", "description": "d"}
    f = NormalizedFinding.model_validate(old)
    assert f.sources == [] and f.verified is False and f.merged_ids == []
