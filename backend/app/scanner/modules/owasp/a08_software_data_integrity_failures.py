"""
A08:2021 - Software and Data Integrity Failures.

Partially detectable: we can passively check whether the site sets a
Content-Security-Policy that constrains script sources (a prerequisite
for enforcing subresource/script integrity in the browser). We cannot
inspect the actual page markup for Subresource Integrity (SRI)
attributes or verify CI/CD pipeline integrity, so this stays a
low-confidence, partial indicator.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, HeaderState, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a08_software_data_integrity_failures"
OWASP_CATEGORY = "A08:2021 - Software and Data Integrity Failures"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    csp_finding = next(
        (f for f in context.header_findings if f.header_name == "Content-Security-Policy"),
        None,
    )

    if csp_finding is None or csp_finding.state == HeaderState.MISSING:
        return [
            OwaspFinding(
                id=str(uuid.uuid4()),
                module=MODULE,
                owasp_category=OWASP_CATEGORY,
                title="No Content-Security-Policy to constrain script sources",
                severity=Severity.LOW,
                confidence="low",
                description=(
                    "Without a Content-Security-Policy restricting script-src, "
                    "the browser has no enforced mechanism to reject "
                    "unauthorized or tampered scripts. This is a partial "
                    "indicator only — actual Subresource Integrity usage and "
                    "build-pipeline integrity cannot be assessed passively."
                ),
                evidence="Content-Security-Policy header is missing.",
                recommendation="Define a script-src policy, and use Subresource Integrity (SRI) for third-party scripts.",
                affected_component=context.target.hostname,
                detection_type=DetectionType.PARTIAL,
            )
        ]

    return [
        OwaspFinding(
            id=str(uuid.uuid4()),
            module=MODULE,
            owasp_category=OWASP_CATEGORY,
            title="Content-Security-Policy present",
            severity=Severity.INFO,
            confidence="low",
            description=(
                "A Content-Security-Policy is present, which can help enforce "
                "script-source integrity. Actual SRI usage and pipeline "
                "integrity were not assessed (outside passive scope)."
            ),
            evidence=csp_finding.evidence,
            recommendation="No action needed based on passive analysis.",
            affected_component=context.target.hostname,
            detection_type=DetectionType.PARTIAL,
        )
    ]
