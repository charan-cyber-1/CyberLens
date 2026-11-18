"""Phase 6 analysis models: pure data, JSON-serializable, no I/O."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field

from app.scanner.active.models import ActiveScanResult
from app.scanner.models import ScanResult


# Display order for severities, most severe first. "info" is the API's value for
# Informational. Single source of truth for sorting findings, groups and DB rows.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


def severity_rank(severity: str) -> int:
    """0 = most severe. Unknown values sort last (after info)."""
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)


class EvidenceRef(BaseModel):
    """Points a normalized finding back to the exact scanner output that produced it."""
    source: str  # "passive_header" | "passive_owasp" | "active"
    module: str  # producing module / check_id
    test_id: Optional[str] = None  # active test that produced the evidence
    original_id: str  # id of the original finding in its scan result
    summary: Optional[str] = None
    detail: Optional[dict[str, Any]] = None  # active evidence_detail, when present


class NormalizedFinding(BaseModel):
    id: str  # "<source>:<original_id>", unique across passive + active
    source: str  # "passive" | "active"
    owasp_category: Optional[str] = None  # "A01".."A10"
    title: str
    severity: str  # info | low | medium | high | critical
    confidence: str  # confirmed | high | medium | low | not_testable
    confidence_score: float  # 0.0 - 1.0
    finding_class: str  # "confirmed" | "indicator" | "informational"
    description: str
    recommendation: Optional[str] = None
    affected_component: Optional[str] = None
    evidence: list[EvidenceRef] = Field(default_factory=list)
    # Additive fields (defaults keep older stored payloads valid).
    sources: list[str] = Field(default_factory=list)  # every scan layer that observed it
    verified: bool = False  # directly confirmed with evidence, or seen by passive AND active
    merged_ids: list[str] = Field(default_factory=list)  # duplicate findings folded into this one


class CorrelatedGroup(BaseModel):
    id: str
    owasp_category: Optional[str] = None
    affected_component: Optional[str] = None
    scope: str  # "component" | "category" (category-level = no specific component)
    title: str
    severity: str  # highest member severity
    confidence: str
    confidence_score: float
    corroborated: bool  # passive AND active observed the same component
    sources: list[str]
    finding_ids: list[str]


class SecuritySummary(BaseModel):
    risk_score: int  # 0 - 100
    risk_level: str  # minimal | low | medium | high | critical
    total_findings: int
    total_groups: int
    confirmed_count: int
    indicator_count: int
    informational_count: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    top_group_ids: list[str]
    notes: list[str] = Field(default_factory=list)
    # Additive fields.
    duplicates_merged: int = 0
    assessed_categories: list[str] = Field(default_factory=list)
    unassessed_categories: list[str] = Field(default_factory=list)


class AnalysisRequest(BaseModel):
    scan: Optional[ScanResult] = None
    active: Optional[ActiveScanResult] = None


class AnalysisResult(BaseModel):
    target: Optional[str] = None
    findings: list[NormalizedFinding]
    groups: list[CorrelatedGroup]
    summary: SecuritySummary
    # Additive fields.
    owasp_coverage: dict[str, str] = Field(default_factory=dict)  # A01..A10 -> status
    sources_used: list[str] = Field(default_factory=list)  # "passive" and/or "active"
