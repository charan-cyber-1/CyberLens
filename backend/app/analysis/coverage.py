"""OWASP A01-A10 coverage: what was genuinely assessed, and what was not.

A category counts as assessed only if a real check ran for it. Placeholder
analyzers that merely say "this needs active testing" never count, and neither
do categories that were skipped, out of scope, disabled, errored or incomplete.
The scanners' own raw coverage output is left untouched; the correction is
applied here so the stored/dashboard/report coverage is trustworthy.
"""

from __future__ import annotations

from typing import Optional

from app.analysis.normalizer import normalize_category
from app.scanner.active.models import ActiveScanResult
from app.scanner.models import ScanResult

OWASP_IDS: tuple[str, ...] = tuple(f"A{i:02d}" for i in range(1, 11))

# Passive analyzers for these categories only emit a "requires active testing"
# note (a03_injection, a01, a04, a07, a09, a10). They test nothing.
PASSIVE_NOT_TESTABLE = frozenset({"A01", "A03", "A04", "A07", "A09", "A10"})

# Statuses meaning a real check ran. Everything else (not_testable,
# scope_required, disabled, not_implemented, incomplete, module_error,
# not_assessed, not_requested, not_reported) is NOT an assessment.
ASSESSED_STATUSES = frozenset({
    "confirmed", "indicator", "no_issues_observed",          # active
    "findings_reported", "assessed_no_findings", "evidence_recorded",  # passive
})

# When both layers assessed a category, report the most informative outcome.
_RANK = {
    "confirmed": 5, "indicator": 4, "findings_reported": 3, "evidence_recorded": 3,
    "no_issues_observed": 2, "assessed_no_findings": 2,
}
# Otherwise report the most explanatory reason it was not assessed.
_REASON_RANK = {
    "incomplete": 6, "module_error": 5, "scope_required": 4, "disabled": 3,
    "not_implemented": 3, "not_testable": 2, "not_assessed": 2,
    "not_requested": 1, "not_reported": 0,
}


def is_assessed(status: Optional[str]) -> bool:
    return status in ASSESSED_STATUSES


def _is_issue(finding) -> bool:
    return str(getattr(finding.severity, "value", finding.severity)).lower() != "info"


def passive_coverage(result: ScanResult) -> dict[str, str]:
    """Corrected A01-A10 coverage for a passive scan."""
    raw = result.owasp_coverage or {}
    findings = [*result.header_findings, *result.owasp_findings]
    with_findings: set[str] = set()
    with_issues: set[str] = set()
    for f in findings:
        cat = normalize_category(getattr(f, "owasp_category", None) or getattr(f, "category", None))
        if cat:
            with_findings.add(cat)
            if _is_issue(f):
                with_issues.add(cat)
    technologies = result.website_info.technologies if result.website_info else []

    out: dict[str, str] = {}
    for cat in OWASP_IDS:
        state = raw.get(cat)
        if state in ("module_error", "not_assessed"):
            out[cat] = state  # the scanner itself said it could not assess this
        elif cat in PASSIVE_NOT_TESTABLE:
            out[cat] = "not_testable"
        elif cat == "A06" and not technologies:
            out[cat] = "not_assessed"  # no disclosed versions: component currency unknown
        elif state in ("findings_reported", "assessed_no_findings"):
            out[cat] = "findings_reported" if cat in with_issues else "assessed_no_findings"
        elif state is None:  # no scanner-provided coverage (hand-built/legacy result)
            out[cat] = "evidence_recorded" if cat in with_findings else "not_reported"
        else:
            out[cat] = state
    return out


def active_coverage(result: ActiveScanResult) -> dict[str, str]:
    """A01-A10 coverage for an active scan, from its per-category assessment."""
    out = {a.category: a.status for a in (result.owasp_assessment or [])}
    if out:
        return {cat: out.get(cat, "not_reported") for cat in OWASP_IDS}
    # No assessment recorded: only categories with an actual finding show evidence of testing.
    derived = {cat: "not_reported" for cat in OWASP_IDS}
    for f in result.findings:
        cat = normalize_category(f.owasp_category)
        if cat:
            confirmed = getattr(f.confidence, "value", f.confidence) == "confirmed"
            if confirmed:
                derived[cat] = "confirmed"
            elif derived[cat] != "confirmed":
                derived[cat] = "indicator"
    return derived


def merge_coverage(passive: Optional[dict[str, str]], active: Optional[dict[str, str]]) -> dict[str, str]:
    """Union of two layers: assessed if either assessed it, else the best 'why not'."""
    passive, active = passive or {}, active or {}
    out: dict[str, str] = {}
    for cat in OWASP_IDS:
        candidates = [s for s in (active.get(cat), passive.get(cat)) if s]
        assessed = [s for s in candidates if is_assessed(s)]
        if assessed:
            out[cat] = max(assessed, key=lambda s: _RANK.get(s, 0))
        elif candidates:
            out[cat] = max(candidates, key=lambda s: _REASON_RANK.get(s, 0))
        else:
            out[cat] = "not_reported"
    return out


def split_categories(coverage: dict[str, str]) -> tuple[list[str], list[str]]:
    """(assessed, unassessed) category ids, in A01..A10 order."""
    assessed = [c for c in OWASP_IDS if is_assessed(coverage.get(c))]
    return assessed, [c for c in OWASP_IDS if c not in assessed]
