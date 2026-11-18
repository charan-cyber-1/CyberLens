"""
Pydantic models for the active testing layer.

ActiveFinding deliberately mirrors OwaspFinding's field set (id, module,
owasp_category, title, severity, confidence, description, evidence,
recommendation, affected_component, detection_type) so anything already
built to render/report OwaspFinding-shaped objects works unmodified on
active findings too — it only adds `test_id` and a structured
`evidence_detail` on top, both optional/additive.

Severity, ModuleError and ScanStatus are reused directly from the
passive scanner rather than redefined, so the two layers can never
drift into incompatible vocabularies.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, computed_field

from app.scanner.discovery.models import DiscoveredEndpoint, DiscoveryResult
from app.scanner.models import ModuleError, ScanStatus, Severity  # reused, not duplicated

__all__ = [
    "ModuleError",
    "ScanStatus",
    "Severity",
    "ActiveConfidence",
    "RequestMetadata",
    "ResponseMetadata",
    "ActiveEvidence",
    "ActiveFinding",
    "CategoryAssessment",
    "ActiveScanResult",
]



class ActiveConfidence(str, enum.Enum):
    """
    How certain a finding is. A check must never report CONFIRMED
    unless it directly observed unambiguous evidence.
    """
    CONFIRMED = "confirmed"        # directly observed, unambiguous evidence
    POTENTIAL = "potential"        # a real signal was observed but isn't conclusive on its own
    NOT_TESTABLE = "not_testable"  # this category/check can't be reliably assessed via active HTTP probing


# --------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------

class RequestMetadata(BaseModel):
    """
    What was sent. Headers are pre-redacted by app.scanner.active.evidence
    before this model is constructed — Authorization/Cookie/etc. never
    reach here.
    """
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)


class ResponseMetadata(BaseModel):
    """
    What came back. body_snippet is short and only populated when a
    check explicitly opts in — full response bodies are never stored.
    """
    status_code: Optional[int] = None
    headers: dict[str, str] = Field(default_factory=dict)
    elapsed_ms: Optional[float] = None
    body_snippet: Optional[str] = None


class ActiveEvidence(BaseModel):
    test_id: str
    endpoint: str
    request: Optional[RequestMetadata] = None
    response: Optional[ResponseMetadata] = None
    observed_behavior: str
    comparison: Optional[str] = None  # e.g. baseline-vs-test-request diff description
    captured_at: datetime


# --------------------------------------------------------------------------
# Findings — field-compatible with app.scanner.models.OwaspFinding
# --------------------------------------------------------------------------

class ActiveFinding(BaseModel):
    id: str
    module: str  # the check_id, e.g. "a05-exposed-env-file"
    owasp_category: str
    title: str
    severity: Severity
    confidence: ActiveConfidence
    description: str
    evidence: Optional[str] = None  # short human-readable summary (report-compatible)
    recommendation: Optional[str] = None
    affected_component: Optional[str] = None
    detection_type: str = "active_tested"  # "active_tested" | "not_tested"
    test_id: str
    evidence_detail: Optional[ActiveEvidence] = None  # rich structured evidence, additive

    @computed_field  # type: ignore[prop-decorator]
    @property
    def finding_class(self) -> str:
        """'confirmed' only for directly observed evidence; everything else is an 'indicator'."""
        return "confirmed" if self.confidence == ActiveConfidence.CONFIRMED else "indicator"


class CategoryAssessment(BaseModel):
    """Per-OWASP-category outcome of an active scan (one entry for each of A01-A10)."""
    category: str
    name: str
    status: str  # confirmed | indicator | no_issues_observed | incomplete | not_testable
    #              | scope_required | disabled | not_requested | not_implemented
    checks_run: list[str] = Field(default_factory=list)
    checks_errored: list[str] = Field(default_factory=list)
    confirmed_finding_ids: list[str] = Field(default_factory=list)
    indicator_finding_ids: list[str] = Field(default_factory=list)
    note: Optional[str] = None


# --------------------------------------------------------------------------
# Top-level active scan result
# --------------------------------------------------------------------------

class ActiveScanResult(BaseModel):
    status: ScanStatus
    mode: str = "active"
    target: str        # the exact URL the caller supplied, echoed back verbatim
    hostname: str
    findings: list[ActiveFinding] = Field(default_factory=list)
    tested_categories: list[str] = Field(default_factory=list)
    skipped_categories: list[str] = Field(default_factory=list)
    not_testable_categories: dict[str, str] = Field(default_factory=dict)  # category -> reason
    module_errors: list[ModuleError] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)  # plain-language gaps in this scan
    scope_required_categories: dict[str, str] = Field(default_factory=dict)  # category -> reason
    disabled_tests: list[str] = Field(default_factory=list)  # check_ids not run by configuration
    owasp_assessment: list[CategoryAssessment] = Field(default_factory=list)
    discovery: Optional[DiscoveryResult] = None
    discovered_endpoints: list[DiscoveredEndpoint] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime
    duration_ms: float

