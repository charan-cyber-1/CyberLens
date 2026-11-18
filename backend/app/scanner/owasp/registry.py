from typing import Callable

from app.models.finding import Finding
from app.scanner.owasp.a05_security_misconfiguration import (
    map_a05_findings,
)


# Type definition for an OWASP scanner
OWASPScanner = Callable[[list[Finding]], list[Finding]]


# Registered OWASP scanners
OWASP_SCANNERS: dict[str, OWASPScanner] = {
    "A05": map_a05_findings,
}


def run_owasp_scanners(
    findings: list[Finding],
) -> list[Finding]:

    all_findings: list[Finding] = []

    for scanner in OWASP_SCANNERS.values():
        scanner_findings = scanner(findings)
        all_findings.extend(scanner_findings)

    return all_findings