"""
A01:2021 - Broken Access Control.

This category concerns authorization logic (can user A reach user B's
data, can a role's permission boundary be bypassed, etc). None of that
is observable through unauthenticated, passive analysis — it requires
authenticated, active testing, which is explicitly out of scope for
CyberLens (see SRS section 18).
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a01_broken_access_control"
OWASP_CATEGORY = "A01:2021 - Broken Access Control"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    return [
        OwaspFinding(
            id=str(uuid.uuid4()),
            module=MODULE,
            owasp_category=OWASP_CATEGORY,
            title="Broken access control requires active testing",
            severity=Severity.INFO,
            confidence="informational",
            description=(
                "Broken access control (e.g. missing authorization checks, "
                "insecure direct object references, privilege escalation) "
                "can only be reliably identified through authenticated, "
                "active testing against the application's own logic."
            ),
            evidence=None,
            recommendation=(
                "Perform authenticated access-control testing (e.g. role-based "
                "and object-level authorization tests) as part of a manual or "
                "dedicated dynamic security assessment."
            ),
            affected_component=context.target.hostname,
            detection_type=DetectionType.INFORMATIONAL,
        )
    ]
