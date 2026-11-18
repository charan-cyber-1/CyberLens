"""
A10:2021 - Server-Side Request Forgery (SSRF).

Confirming SSRF requires actively inducing the target server to make
requests on the scanner's behalf (e.g. supplying attacker-controlled
URLs to server-side fetch functionality). CyberLens explicitly never
does this (see SRS sections 3, 9, 18) — it is informational only.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a10_ssrf"
OWASP_CATEGORY = "A10:2021 - Server-Side Request Forgery (SSRF)"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    return [
        OwaspFinding(
            id=str(uuid.uuid4()),
            module=MODULE,
            owasp_category=OWASP_CATEGORY,
            title="SSRF requires active testing (out of scope)",
            severity=Severity.INFO,
            confidence="informational",
            description=(
                "Confirming server-side request forgery requires actively "
                "inducing the target to make attacker-influenced outbound "
                "requests. CyberLens is a passive scanner and never performs "
                "this kind of active probing."
            ),
            evidence=None,
            recommendation="Review any server-side URL-fetching functionality for allow-listing and internal-network egress restrictions.",
            affected_component=context.target.hostname,
            detection_type=DetectionType.INFORMATIONAL,
        )
    ]
