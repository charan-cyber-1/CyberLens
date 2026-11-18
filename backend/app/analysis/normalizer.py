"""Normalize passive (header + OWASP) and active findings into one shape."""

from __future__ import annotations

import re
from typing import Optional

from app.analysis.models import EvidenceRef, NormalizedFinding
from app.scanner.active.models import ActiveFinding
from app.scanner.models import HeaderFinding, HeaderState, OwaspFinding

_CAT_RE = re.compile(r"A(10|0[1-9])", re.IGNORECASE)
_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def normalize_category(raw: Optional[str]) -> Optional[str]:
    m = _CAT_RE.search(raw or "")
    return f"A{m.group(1)}" if m else None


_MODULE_CAT_RE = re.compile(r"^a(10|0[1-9])(?![0-9])", re.IGNORECASE)


def category_for(raw: Optional[str], module: Optional[str] = None) -> Optional[str]:
    """OWASP category from the finding's own field, else from its module id
    (e.g. "a05_security_misconfiguration", "a01-exposed-admin-paths"). Never guessed."""
    cat = normalize_category(raw)
    if cat:
        return cat
    m = _MODULE_CAT_RE.match((module or "").strip())
    return f"A{m.group(1)}" if m else None


# How much to trust a finding given its own stated confidence.
_OWN_CONFIDENCE_FACTOR = {
    "confirmed": 1.0, "high": 1.0, "medium": 0.9, "low": 0.7, "informational": 0.6,
}
_NO_EVIDENCE_FACTOR = 0.85  # a claim with nothing to back it up is less certain


def has_evidence(summary: Optional[str], detail=None) -> bool:
    return bool((summary or "").strip()) or detail is not None


def score_confidence(base: float, own_confidence: Optional[str] = None, evidence_present: bool = True) -> float:
    """Confidence 0-1 from three inputs:
    * base: how the finding was obtained (detection type / active outcome),
    * own_confidence: the confidence label the producing module attached,
    * evidence_present: whether any supporting evidence was recorded.
    A finding that is not testable stays 0. Unlabelled findings get a mild discount."""
    if base <= 0:
        return 0.0
    factor = _OWN_CONFIDENCE_FACTOR.get((own_confidence or "").strip().lower(), 0.9 if own_confidence else 1.0)
    score = base * factor * (1.0 if evidence_present else _NO_EVIDENCE_FACTOR)
    return max(0.0, min(0.99, score))


def _sev(raw) -> str:
    v = str(getattr(raw, "value", raw)).lower()
    return v if v in _SEVERITIES else "info"


def confidence_label(score: float) -> str:
    if score >= 0.95:
        return "confirmed"
    if score >= 0.75:
        return "high"
    if score >= 0.45:
        return "medium"
    return "low" if score > 0 else "not_testable"


def _klass(score: float, severity: str) -> str:
    if severity == "info" or score < 0.3:
        return "informational"
    return "confirmed" if score >= 0.95 else "indicator"


def _make(**kw) -> NormalizedFinding:
    score = round(kw.pop("score"), 2)
    sev = kw["severity"]
    klass = _klass(score, sev)
    return NormalizedFinding(
        confidence=confidence_label(score),
        confidence_score=score,
        finding_class=klass,
        sources=[kw["source"]],
        verified=klass == "confirmed",  # directly observed, with evidence
        **kw,
    )


def normalize_header_finding(f: HeaderFinding) -> NormalizedFinding:
    # Header state is read directly from the response: missing/weak is an
    # observation (high certainty); present/deprecated is informational.
    observed = f.state in (HeaderState.MISSING, HeaderState.WEAK)
    return _make(
        id=f"passive:{f.id}",
        source="passive",
        owasp_category=normalize_category(f.owasp_category or f.category),
        title=f.title,
        severity=_sev(f.severity),
        score=score_confidence(0.9 if observed else 0.2, f.confidence, has_evidence(f.evidence)),
        description=f.description,
        recommendation=f.recommendation,
        affected_component=f.header_name,
        evidence=[EvidenceRef(source="passive_header", module="http_headers",
                              original_id=f.id, summary=f.evidence)],
    )


_DETECTION_SCORE = {"fully_detectable": 0.85, "partial": 0.5, "informational": 0.2}


def normalize_owasp_finding(f: OwaspFinding) -> NormalizedFinding:
    base = _DETECTION_SCORE.get(f.detection_type.value, 0.5)
    return _make(
        id=f"passive:{f.id}",
        source="passive",
        owasp_category=category_for(f.owasp_category, f.module),
        title=f.title,
        severity=_sev(f.severity),
        score=score_confidence(base, f.confidence, has_evidence(f.evidence)),
        description=f.description,
        recommendation=f.recommendation,
        affected_component=f.affected_component,
        evidence=[EvidenceRef(source="passive_owasp", module=f.module,
                              original_id=f.id, summary=f.evidence)],
    )


_ACTIVE_SCORE = {"confirmed": 0.95, "potential": 0.5, "not_testable": 0.0}


def normalize_active_finding(f: ActiveFinding) -> NormalizedFinding:
    detail = f.evidence_detail.model_dump(mode="json") if f.evidence_detail else None
    return _make(
        id=f"active:{f.id}",
        source="active",
        owasp_category=category_for(f.owasp_category, f.module),
        title=f.title,
        severity=_sev(f.severity),
        # "confirmed" without any recorded evidence is not verified: it is scored
        # lower (see score_confidence) and so is not classed as confirmed.
        score=score_confidence(_ACTIVE_SCORE[f.confidence.value], None,
                               has_evidence(f.evidence, f.evidence_detail)),
        description=f.description,
        recommendation=f.recommendation,
        affected_component=f.affected_component,
        evidence=[EvidenceRef(source="active", module=f.module, test_id=f.test_id,
                              original_id=f.id, summary=f.evidence, detail=detail)],
    )
