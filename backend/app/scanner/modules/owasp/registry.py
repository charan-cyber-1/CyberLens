"""
Pluggable OWASP Top 10 (2021) category registry.

Each entry maps a short key to an analyze(context) -> list[OwaspFinding]
function. Adding a new category module means adding one line here.
"""

from __future__ import annotations

from typing import Callable

from app.scanner.models import OwaspFinding
from app.scanner.modules.owasp import (
    a01_broken_access_control,
    a02_cryptographic_failures,
    a03_injection,
    a04_insecure_design,
    a05_security_misconfiguration,
    a06_vulnerable_outdated_components,
    a07_identification_authentication_failures,
    a08_software_data_integrity_failures,
    a09_security_logging_monitoring_failures,
    a10_ssrf,
)
from app.scanner.modules.owasp.context import OwaspContext

OwaspAnalyzer = Callable[[OwaspContext], list[OwaspFinding]]

OWASP_ANALYZERS: dict[str, OwaspAnalyzer] = {
    "A01": a01_broken_access_control.analyze,
    "A02": a02_cryptographic_failures.analyze,
    "A03": a03_injection.analyze,
    "A04": a04_insecure_design.analyze,
    "A05": a05_security_misconfiguration.analyze,
    "A06": a06_vulnerable_outdated_components.analyze,
    "A07": a07_identification_authentication_failures.analyze,
    "A08": a08_software_data_integrity_failures.analyze,
    "A09": a09_security_logging_monitoring_failures.analyze,
    "A10": a10_ssrf.analyze,
}


def run_owasp_analysis(context: OwaspContext) -> list[OwaspFinding]:
    findings, _coverage = run_owasp_analysis_with_coverage(context)
    return findings


def run_owasp_analysis_with_coverage(
    context: OwaspContext,
) -> tuple[list[OwaspFinding], dict[str, str]]:
    all_findings: list[OwaspFinding] = []
    coverage: dict[str, str] = {}
    for category, analyzer in OWASP_ANALYZERS.items():
        # A single category module misbehaving shouldn't take down the
        # rest of the OWASP analysis, or the whole scan.
        try:
            findings = analyzer(context)
            all_findings.extend(findings)
            coverage[category] = "findings_reported" if findings else "assessed_no_findings"
        except Exception:  # noqa: BLE001
            coverage[category] = "module_error"
    return all_findings, coverage
