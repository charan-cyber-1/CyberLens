"""
A09:2021 - Security Logging and Monitoring Failures.

Whether an application logs security events or has monitoring/alerting
in place is entirely internal and invisible from outside the network
boundary. Always informational.
"""

from __future__ import annotations

import uuid

from app.scanner.models import DetectionType, OwaspFinding, Severity
from app.scanner.modules.owasp.context import OwaspContext

MODULE = "a09_security_logging_monitoring_failures"
OWASP_CATEGORY = "A09:2021 - Security Logging and Monitoring Failures"


def analyze(context: OwaspContext) -> list[OwaspFinding]:
    return [
        OwaspFinding(
            id=str(uuid.uuid4()),
            module=MODULE,
            owasp_category=OWASP_CATEGORY,
            title="Logging and monitoring posture is not externally observable",
            severity=Severity.INFO,
            confidence="informational",
            description=(
                "Whether security events are logged, monitored, and alerted on "
                "is an internal operational concern that cannot be observed "
                "from outside the target's network boundary."
            ),
            evidence=None,
            recommendation="Review logging/alerting coverage internally against your incident-response requirements.",
            affected_component=context.target.hostname,
            detection_type=DetectionType.INFORMATIONAL,
        )
    ]
