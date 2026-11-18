"""
A02:2021 - Cryptographic Failures.

Partially detectable: we can passively observe transport-layer crypto
posture (is the site served over HTTPS at all, is the certificate
valid, is an obsolete TLS protocol still offered) via the SSL/TLS
analyzer. We cannot assess application-level crypto (how passwords or
data at rest are stored), so findings here are limited to what the
TLS handshake itself reveals.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a02_cryptographic_failures"
OWASP_CATEGORY = "A02:2021 - Cryptographic Failures"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    findings: list[OwaspFinding] = []

    if not context.target.is_https:
        findings.append(
            OwaspFinding(
                id=str(uuid.uuid4()),
                module=MODULE,
                owasp_category=OWASP_CATEGORY,
                title="Site served over unencrypted HTTP",
                severity=Severity.HIGH,
                confidence="high",
                description="The target was scanned over plain HTTP; all traffic is unencrypted.",
                evidence=f"Scheme: {context.target.scheme}",
                recommendation="Serve the site over HTTPS and redirect all HTTP traffic to HTTPS.",
                affected_component=context.target.hostname,
                detection_type=DetectionType.PARTIAL,
            )
        )
        return findings

    ssl = context.ssl
    if ssl is None or not ssl.applicable:
        return findings

    if ssl.issues:
        for issue in ssl.issues:
            findings.append(
                OwaspFinding(
                    id=str(uuid.uuid4()),
                    module=MODULE,
                    owasp_category=OWASP_CATEGORY,
                    title="TLS configuration weakness",
                    severity=Severity.MEDIUM if "obsolete" in issue.lower() else Severity.HIGH,
                    confidence="high",
                    description="An issue was observed in the server's TLS/certificate configuration.",
                    evidence=issue,
                    recommendation="Renew/replace the certificate and disable obsolete TLS protocol versions.",
                    affected_component=context.target.hostname,
                    detection_type=DetectionType.PARTIAL,
                )
            )
    else:
        findings.append(
            OwaspFinding(
                id=str(uuid.uuid4()),
                module=MODULE,
                owasp_category=OWASP_CATEGORY,
                title="No obvious TLS weaknesses observed",
                severity=Severity.INFO,
                confidence="medium",
                description="Passive TLS analysis did not surface expired certificates, hostname mismatches, or obsolete protocols.",
                evidence=f"Negotiated protocol: {ssl.protocol}, grade: {ssl.grade}",
                recommendation="No action needed based on passive analysis.",
                affected_component=context.target.hostname,
                detection_type=DetectionType.PARTIAL,
            )
        )

    return findings
