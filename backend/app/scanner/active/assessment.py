"""
OWASP Top 10 (2021) assessment built from what an active scan actually
did. Every category A01-A10 gets an entry, so the result is explicit about
what was confirmed, what is only an indicator, and what was not assessed
(and why) — never an implied "pass".
"""

from __future__ import annotations

from app.scanner.active.models import ActiveFinding, CategoryAssessment

OWASP_NAMES = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
}


def build_assessment(
    *,
    requested: list[str],
    planned: dict[str, list[str]],  # category -> check_ids that survived filtering
    ran: set[str],
    errored: set[str],
    findings: list[ActiveFinding],
    skipped: list[str],
    not_testable: dict[str, str],
    scope_required: dict[str, str],
    disabled_by_category: dict[str, list[str]],
) -> list[CategoryAssessment]:
    result: list[CategoryAssessment] = []
    for cat, name in OWASP_NAMES.items():
        entry = CategoryAssessment(category=cat, name=name, status="not_requested")
        if cat in requested:
            if cat in not_testable:
                entry.status, entry.note = "not_testable", not_testable[cat]
            elif cat in scope_required:
                entry.status, entry.note = "scope_required", scope_required[cat]
            elif cat in skipped:
                entry.status, entry.note = "not_implemented", "No active check is implemented."
            elif not planned.get(cat):
                entry.status = "disabled"
                entry.note = "All checks for this category are disabled."
                entry.checks_run = []
            else:
                ids = planned[cat]
                entry.checks_run = [c for c in ids if c in ran]
                entry.checks_errored = [c for c in ids if c in errored]
                cat_findings = [f for f in findings if f.module in ids]
                entry.confirmed_finding_ids = [
                    f.id for f in cat_findings if f.finding_class == "confirmed"
                ]
                entry.indicator_finding_ids = [
                    f.id for f in cat_findings if f.finding_class == "indicator"
                ]
                if entry.confirmed_finding_ids:
                    entry.status = "confirmed"
                elif entry.indicator_finding_ids:
                    entry.status = "indicator"
                    entry.note = "Indicators only; not confirmed vulnerabilities."
                elif len(entry.checks_run) < len(ids) or entry.checks_errored:
                    entry.status = "incomplete"
                    entry.note = "One or more checks did not complete."
                else:
                    entry.status = "no_issues_observed"
                    entry.note = "No issues observed by the checks run; not proof of absence."
            if disabled_by_category.get(cat) and entry.status != "disabled":
                entry.note = (entry.note or "") + f" Disabled checks: {', '.join(disabled_by_category[cat])}."
                entry.note = entry.note.strip()
        result.append(entry)
    return result
