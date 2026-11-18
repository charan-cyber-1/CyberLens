"""
A07:2021 - Identification and Authentication Failures.

Assessing authentication (weak password policy, missing MFA, session
fixation, credential stuffing exposure) requires interacting with the
login flow itself. CyberLens does not perform authenticated or
credential-based testing, so this is always informational.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a07_identification_authentication_failures"
OWASP_CATEGORY = "A07:2021 - Identification and Authentication Failures"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    return [
        OwaspFinding(
            id=str(uuid.uuid4()),
            module=MODULE,
            owasp_category=OWASP_CATEGORY,
            title="Authentication weaknesses require active testing",
            severity=Severity.INFO,
            confidence="informational",
            description=(
                "Authentication and session-management weaknesses (weak "
                "password policy, missing MFA, session fixation) cannot be "
                "assessed without interacting with the login flow, which "
                "CyberLens's passive scanner does not do."
            ),
            evidence=None,
            recommendation="Review authentication flows manually or with dedicated authenticated testing tools.",
            affected_component=context.target.hostname,
            detection_type=DetectionType.INFORMATIONAL,
        )
    ]
