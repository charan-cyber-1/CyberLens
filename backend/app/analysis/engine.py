"""Correlation, severity/confidence calculation, and risk scoring."""

from __future__ import annotations

import re
from collections import Counter
from typing import Optional
from urllib.parse import urlsplit

from app.analysis.coverage import active_coverage, merge_coverage, passive_coverage, split_categories
from app.analysis.models import (
    SEVERITY_ORDER,
    AnalysisResult,
    CorrelatedGroup,
    NormalizedFinding,
    SecuritySummary,
    severity_rank,
)
from app.analysis.normalizer import (
    confidence_label,
    normalize_active_finding,
    normalize_header_finding,
    normalize_owasp_finding,
)
from app.scanner.active.models import ActiveScanResult
from app.scanner.models import ScanResult

_ORDER = list(reversed(SEVERITY_ORDER))  # ascending: info -> critical
# Per-group risk weight at full confidence; scaled by confidence_score.
_WEIGHT = {"info": 0.0, "low": 0.03, "medium": 0.08, "high": 0.20, "critical": 0.40}
_CORROBORATION_BOOST = 0.15


class ScanTargetMismatchError(ValueError):
    """Raised when passive and active results belong to different origins."""


def _origin(url: str) -> tuple[str, str, int | None]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80 if scheme == "http" else None)
    return scheme, hostname, port


def normalize_all(scan: Optional[ScanResult], active: Optional[ActiveScanResult]) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    if scan:
        out += [normalize_header_finding(f) for f in scan.header_findings]
        out += [normalize_owasp_finding(f) for f in scan.owasp_findings]
    if active:
        out += [normalize_active_finding(f) for f in active.findings]
    return out


def sort_findings(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Critical -> High -> Medium -> Low -> Informational; then most confident first.
    Ties break on category, title and id so the order is deterministic."""
    return sorted(findings, key=lambda f: (
        severity_rank(f.severity), -f.confidence_score,
        f.owasp_category or "~", f.title.lower(), f.id,
    ))


def _norm_text(value: Optional[str]) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").lower()).strip()


def _dup_key(f: NormalizedFinding) -> tuple[str, str, str]:
    return f.owasp_category or "unmapped", _norm_text(f.affected_component), _norm_text(f.title)


def _is_corroborated(members: list[NormalizedFinding]) -> bool:
    """Passive AND active both observed the same specific component."""
    sources = {src for m in members for src in (m.sources or [m.source])}
    comp = any((m.affected_component or "").strip() for m in members)
    return comp and len(sources) > 1 and any(m.confidence_score >= 0.3 for m in members)


def merge_duplicates(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Fold equivalent findings (same OWASP category, component and title) into one.

    Overlapping scanner modules report the same observation (e.g. the header
    analyzer and the A05 module both flag a missing header). The merged finding
    keeps the highest severity and confidence, the union of distinct evidence,
    and the first non-empty description/recommendation. Nothing is invented.
    """
    buckets: dict[tuple[str, str, str], list[NormalizedFinding]] = {}
    for f in findings:
        buckets.setdefault(_dup_key(f), []).append(f)

    merged: list[NormalizedFinding] = []
    for members in buckets.values():
        if len(members) == 1:
            merged.append(members[0])
            continue
        rep = max(members, key=lambda m: (-severity_rank(m.severity), m.confidence_score))
        ordered = [rep] + [m for m in members if m is not rep]
        evidence, seen = [], set()
        for m in ordered:
            for ref in m.evidence:
                key = (ref.source, ref.module, ref.test_id, ref.summary)
                if key not in seen:
                    seen.add(key)
                    evidence.append(ref)
        score = max(m.confidence_score for m in members)
        klass = max((m.finding_class for m in members), key=("informational", "indicator", "confirmed").index)
        corroborated = _is_corroborated(members)
        merged.append(rep.model_copy(update={
            "severity": min((m.severity for m in members), key=severity_rank),
            "confidence_score": score,
            "confidence": confidence_label(score),
            "finding_class": klass,
            "description": next((m.description for m in ordered if m.description), rep.description),
            "recommendation": next((m.recommendation for m in ordered if m.recommendation), None),
            "affected_component": next((m.affected_component for m in ordered if m.affected_component), None),
            "evidence": evidence,
            "sources": sorted({src for m in members for src in (m.sources or [m.source])}),
            "verified": any(m.verified for m in members) or corroborated,
            "merged_ids": [m.id for m in ordered[1:]],
        }))
    return merged


def _contribution(members: list[NormalizedFinding], corroborated: bool) -> float:
    """Risk of one group: its single strongest (severity weight x confidence).
    Pairing each member's own severity with its own confidence stops a
    low-severity confident finding from lending confidence to a severe weak one."""
    best = 0.0
    for m in members:
        conf = min(0.99, m.confidence_score + _CORROBORATION_BOOST) if corroborated else m.confidence_score
        best = max(best, _WEIGHT[m.severity] * conf)
    return best


def correlate(findings: list[NormalizedFinding]) -> list[CorrelatedGroup]:
    """
    Group findings that describe the same OWASP category + component.
    Severity = highest member severity. Confidence = highest member
    confidence, raised when passive and active testing both observed the
    same specific component (independent corroboration). Findings with no
    component are grouped at category level and never earn the boost.
    Groups are ordered most severe first; ids follow that order.
    """
    buckets: dict[tuple, list[NormalizedFinding]] = {}
    for f in findings:
        comp = (f.affected_component or "").strip().lower()
        buckets.setdefault((f.owasp_category or "unmapped", comp), []).append(f)

    built = []
    for (cat, comp), members in buckets.items():
        sources = sorted({src for m in members for src in (m.sources or [m.source])})
        severity = min((m.severity for m in members), key=severity_rank)
        score = max(m.confidence_score for m in members)
        corroborated = _is_corroborated(members) and bool(comp)
        if corroborated:
            score = min(0.99, score + _CORROBORATION_BOOST)
        top = max(members, key=lambda m: (-severity_rank(m.severity), m.confidence_score))
        built.append((severity, round(score, 2), cat, comp, members, sources, corroborated, top))
    built.sort(key=lambda b: (severity_rank(b[0]), -b[1], b[2], b[3]))

    groups: list[CorrelatedGroup] = []
    for i, (severity, score, cat, comp, members, sources, corroborated, top) in enumerate(built, start=1):
        groups.append(CorrelatedGroup(
            id=f"grp-{i:03d}",
            owasp_category=None if cat == "unmapped" else cat,
            affected_component=top.affected_component,
            scope="component" if comp else "category",
            title=top.title if len(members) == 1 else f"{top.title} (+{len(members) - 1} related)",
            severity=severity,
            confidence=confidence_label(score),
            confidence_score=score,
            corroborated=corroborated,
            sources=sources,
            finding_ids=[m.id for m in members],
        ))
    return groups


def _level(score: int) -> str:
    for floor, name in ((75, "critical"), (50, "high"), (25, "medium"), (5, "low")):
        if score >= floor:
            return name
    return "minimal"


def summarize(findings: list[NormalizedFinding], groups: list[CorrelatedGroup],
              notes: Optional[list[str]] = None, *, duplicates_merged: int = 0,
              coverage: Optional[dict[str, str]] = None) -> SecuritySummary:
    # Noisy-OR over groups: every group contributes once (its strongest
    # severity-weight x confidence), so duplicates and related findings are never
    # counted twice and indicators weigh less than confirmed issues. Bounded 0-100.
    by_id = {f.id: f for f in findings}
    remaining = 1.0
    for g in groups:
        members = [by_id[i] for i in g.finding_ids if i in by_id]
        remaining *= 1.0 - _contribution(members, g.corroborated)
    score = round(100 * (1.0 - remaining))
    classes = Counter(f.finding_class for f in findings)
    severity_counts = Counter(f.severity for f in findings)
    assessed, unassessed = split_categories(coverage or {})
    return SecuritySummary(
        risk_score=score,
        risk_level=_level(score),
        total_findings=len(findings),
        total_groups=len(groups),
        confirmed_count=classes["confirmed"],
        indicator_count=classes["indicator"],
        informational_count=classes["informational"],
        severity_counts={s: severity_counts[s] for s in SEVERITY_ORDER if severity_counts[s]},
        category_counts=dict(sorted(Counter(f.owasp_category or "unmapped" for f in findings).items())),
        top_group_ids=[g.id for g in groups if g.severity != "info"][:5],  # groups are already ranked
        notes=notes or [],
        duplicates_merged=duplicates_merged,
        assessed_categories=assessed,
        unassessed_categories=unassessed,
    )


def analyze(scan: Optional[ScanResult] = None, active: Optional[ActiveScanResult] = None) -> AnalysisResult:
    if scan is not None and active is not None:
        passive_origin = _origin(scan.target.normalized_url)
        active_origin = _origin(active.target)
        if passive_origin != active_origin:
            raise ScanTargetMismatchError(
                "Passive and active scan results must belong to the same origin."
            )

    raw = normalize_all(scan, active)
    findings = sort_findings(merge_duplicates(raw))
    groups = correlate(findings)
    coverage = merge_coverage(
        passive_coverage(scan) if scan else None,
        active_coverage(active) if active else None,
    )
    notes: list[str] = []
    if scan is None:
        notes.append("No passive scan supplied; passive coverage is not reflected.")
    if active is None:
        notes.append("No active scan supplied; indicators are not confirmed by active testing.")
    notes.append("Risk score reflects only what the supplied scans observed; it is not proof of absence.")
    _, unassessed = split_categories(coverage)
    if unassessed:
        notes.append("OWASP categories not assessed (this is not a pass): " + ", ".join(unassessed) + ".")
    target = scan.target.normalized_url if scan else (active.target if active else None)
    return AnalysisResult(
        target=target, findings=findings, groups=groups,
        summary=summarize(findings, groups, notes, duplicates_merged=len(raw) - len(findings), coverage=coverage),
        owasp_coverage=coverage,
        sources_used=[name for name, present in (("passive", scan), ("active", active)) if present is not None],
    )
