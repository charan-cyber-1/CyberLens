"""
A05:2021 - Security Misconfiguration.

Fully detectable from passive analysis: missing/weak HTTP security
headers are a direct, observable misconfiguration. This module maps
each non-compliant HeaderFinding (state MISSING or WEAK) produced by
app.scanner.modules.http_headers into an OwaspFinding under A05 —
functionally the modern equivalent of the original
app.scanner.owasp.a05_security_misconfiguration re-tagging logic,
now producing a fully-specified OwaspFinding instead of just relabeling
a Finding's category.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, HeaderState, OwaspFinding
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a05_security_misconfiguration"
OWASP_CATEGORY = "A05:2021 - Security Misconfiguration"

_NON_COMPLIANT_STATES = {HeaderState.MISSING, HeaderState.WEAK}


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    findings: list[OwaspFinding] = []

    for header_finding in context.header_findings:
        if header_finding.state not in _NON_COMPLIANT_STATES:
            continue

        findings.append(
            OwaspFinding(
                id=str(uuid.uuid4()),
                module=MODULE,
                owasp_category=OWASP_CATEGORY,
                title=header_finding.title,
                severity=header_finding.severity,
                confidence=header_finding.confidence,
                description=header_finding.description,
                evidence=header_finding.evidence,
                recommendation=header_finding.recommendation,
                affected_component=header_finding.header_name,
                detection_type=DetectionType.FULLY_DETECTABLE,
            )
        )

    if not findings:
        findings.append(
            OwaspFinding(
                id=str(uuid.uuid4()),
                module=MODULE,
                owasp_category=OWASP_CATEGORY,
                title="No security misconfiguration observed in HTTP headers",
                severity="info",
                confidence="high",
                description="All checked HTTP security headers are present and appear correctly configured.",
                evidence=None,
                recommendation="No action needed.",
                affected_component=context.target.hostname,
                detection_type=DetectionType.FULLY_DETECTABLE,
            )
        )

    return findings
