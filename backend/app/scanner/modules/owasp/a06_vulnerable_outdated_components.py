"""
A06:2021 - Vulnerable and Outdated Components.

Fully detectable (within limits): when a server discloses its software
name/version via headers (e.g. "Server: Apache/2.2.15" or
"X-Powered-By: PHP/5.6.40"), we can compare it against a small
hardcoded list of clearly end-of-life major versions. This is
necessarily conservative — many servers don't disclose versions at
all, and we never guess a version that wasn't explicitly stated.
"""

from __future__ import annotations

import re
import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a06_vulnerable_outdated_components"
OWASP_CATEGORY = "A06:2021 - Vulnerable and Outdated Components"

# Conservative, well-known EOL thresholds. Anything at/above the
# threshold is NOT flagged (we only flag what's clearly old).
_EOL_RULES = [
    (re.compile(r"apache/(\d+)\.(\d+)", re.I), (2, 4), "Apache HTTP Server"),
    (re.compile(r"nginx/(\d+)\.(\d+)", re.I), (1, 20), "nginx"),
    (re.compile(r"php/(\d+)\.(\d+)", re.I), (7, 4), "PHP"),
    (re.compile(r"openssl/(\d+)\.(\d+)", re.I), (1, 1), "OpenSSL"),
]


def _check_outdated(banner: str) -> str | None:
    for pattern, (major_min, minor_min), name in _EOL_RULES:
        match = pattern.search(banner)
        if not match:
            continue
        major, minor = int(match.group(1)), int(match.group(2))
        if (major, minor) < (major_min, minor_min):
            return f"{name} version {major}.{minor} is below the actively supported {major_min}.{minor_min} baseline and is likely end-of-life."
    return None


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    findings: list[OwaspFinding] = []
    technologies = context.website_info.technologies if context.website_info else []

    if not technologies:
        return [
            OwaspFinding(
                id=str(uuid.uuid4()),
                module=MODULE,
                owasp_category=OWASP_CATEGORY,
                title="No component version information disclosed",
                severity=Severity.INFO,
                confidence="low",
                description="The server did not disclose software name/version information, so component currency cannot be assessed.",
                evidence=None,
                recommendation="No action needed based on passive analysis.",
                affected_component=context.target.hostname,
                detection_type=DetectionType.FULLY_DETECTABLE,
            )
        ]

    for tech in technologies:
        reason = _check_outdated(tech.evidence)
        if reason:
            findings.append(
                OwaspFinding(
                    id=str(uuid.uuid4()),
                    module=MODULE,
                    owasp_category=OWASP_CATEGORY,
                    title=f"Outdated component detected: {tech.name}",
                    severity=Severity.HIGH,
                    confidence="medium",
                    description="A disclosed software version appears to be end-of-life and likely missing security patches.",
                    evidence=reason,
                    recommendation=f"Upgrade {tech.name.split('/')[0]} to a currently supported version.",
                    affected_component=tech.name,
                    detection_type=DetectionType.FULLY_DETECTABLE,
                )
            )
        else:
            findings.append(
                OwaspFinding(
                    id=str(uuid.uuid4()),
                    module=MODULE,
                    owasp_category=OWASP_CATEGORY,
                    title=f"Component version disclosed: {tech.name}",
                    severity=Severity.INFO,
                    confidence="medium",
                    description="Server discloses software identity/version via response headers.",
                    evidence=tech.evidence,
                    recommendation="Consider suppressing version banners to reduce reconnaissance value for attackers, even if the version itself is current.",
                    affected_component=tech.name,
                    detection_type=DetectionType.FULLY_DETECTABLE,
                )
            )

    return findings
