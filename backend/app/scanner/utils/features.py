"""
Deterministic feature generation for the future AI risk predictor
(SRS section 15). No model training happens here — this only produces
clean, normalized numeric/categorical features from the scan result.
"""

from __future__ import annotations

from app.scanner.models import (
    DNSInfo,
    HeaderFinding,
    HeaderState,
    OwaspFinding,
    ScanFeatures,
    SSLInfo,
    WebsiteInfo,
    WhoisInfo,
)

# Headers that count toward the compliance ratio. The deprecated
# X-XSS-Protection header is intentionally excluded — it's informational,
# not a real compliance signal (see http_headers.py).
_COMPLIANCE_TRACKED_HEADERS = 6


def generate_features(
    header_findings: list[HeaderFinding],
    owasp_findings: list[OwaspFinding],
    ssl_info: SSLInfo | None,
    whois_info: WhoisInfo | None,
    dns_info: DNSInfo | None,
    website_info: WebsiteInfo | None,
) -> ScanFeatures:
    tracked_headers = [
        f for f in header_findings if f.state != HeaderState.DEPRECATED_INFORMATIONAL
    ]
    missing_or_weak = [
        f for f in tracked_headers if f.state in (HeaderState.MISSING, HeaderState.WEAK)
    ]
    present = len(tracked_headers) - len(missing_or_weak)
    compliance_ratio = (
        present / len(tracked_headers) if tracked_headers else 0.0
    )

    ssl_grade = ssl_info.grade if ssl_info else None
    ssl_expired = None
    if ssl_info and ssl_info.days_until_expiry is not None:
        ssl_expired = ssl_info.days_until_expiry < 0

    dns_issue_count = len(dns_info.lookup_errors) if dns_info else 0
    technology_count = len(website_info.technologies) if website_info else 0

    severity_counts: dict[str, int] = {}
    for finding in owasp_findings:
        key = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        severity_counts[key] = severity_counts.get(key, 0) + 1

    vulnerability_count = sum(
        count for sev, count in severity_counts.items() if sev in ("low", "medium", "high", "critical")
    )

    return ScanFeatures(
        missing_security_headers=len(missing_or_weak),
        header_compliance_ratio=round(compliance_ratio, 4),
        ssl_grade=ssl_grade,
        ssl_expired=ssl_expired,
        domain_age_days=whois_info.domain_age_days if whois_info else None,
        dns_issue_count=dns_issue_count,
        technology_count=technology_count,
        vulnerability_count=vulnerability_count,
        severity_counts=severity_counts,
    )
