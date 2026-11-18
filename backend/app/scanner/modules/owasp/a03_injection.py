"""
A03:2021 - Injection.

Partially detectable: reliably confirming SQL/command/LDAP/etc.
injection requires sending crafted payloads and observing behavior,
which CyberLens's passive scope explicitly excludes. The only passive
signal available is which server-side technologies were disclosed,
since older/unmaintained stacks are more commonly associated with
unpatched injection vulnerabilities — this is reported as a low-
confidence indicator only, never as a confirmed finding.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a03_injection"
OWASP_CATEGORY = "A03:2021 - Injection"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    technologies = context.website_info.technologies if context.website_info else []

    if technologies:
        tech_list = ", ".join(t.name for t in technologies)
        evidence = f"Disclosed server-side technologies: {tech_list}"
    else:
        evidence = "No server-side technology disclosure observed."

    return [
        OwaspFinding(
            id=str(uuid.uuid4()),
            module=MODULE,
            owasp_category=OWASP_CATEGORY,
            title="Injection vulnerabilities require active testing",
            severity=Severity.INFO,
            confidence="low",
            description=(
                "Confirming injection vulnerabilities (SQL, command, LDAP, etc.) "
                "requires sending test payloads and observing application "
                "behavior, which is outside CyberLens's passive scope. Disclosed "
                "technology is reported only as a low-confidence indicator."
            ),
            evidence=evidence,
            recommendation=(
                "Use parameterized queries/prepared statements throughout, and "
                "validate injection resistance with dedicated dynamic (active) "
                "testing tools or a manual penetration test."
            ),
            affected_component=context.target.hostname,
            detection_type=DetectionType.PARTIAL,
        )
    ]
