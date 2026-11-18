"""
A04:2021 - Insecure Design.

Design-level flaws (missing threat modeling, absent business-logic
safeguards, insecure workflows) aren't observable from the outside by
inspecting headers, DNS, or certificates. This category always yields
an informational note pointing at the right kind of assessment.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a04_insecure_design"
OWASP_CATEGORY = "A04:2021 - Insecure Design"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    return [
        OwaspFinding(
            id=str(uuid.uuid4()),
            module=MODULE,
            owasp_category=OWASP_CATEGORY,
            title="Insecure design requires architectural review",
            severity=Severity.INFO,
            confidence="informational",
            description=(
                "Design-level security flaws (missing threat modeling, absent "
                "business-logic safeguards, unsafe workflows) cannot be "
                "detected through passive, unauthenticated scanning."
            ),
            evidence=None,
            recommendation="Conduct threat modeling and a secure design review with the engineering team.",
            affected_component=context.target.hostname,
            detection_type=DetectionType.INFORMATIONAL,
        )
    ]
