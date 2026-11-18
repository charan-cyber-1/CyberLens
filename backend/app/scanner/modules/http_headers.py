"""
HTTP security header analysis (SRS section 8).

Expands on the original app.scanner.security_headers module: covers all
7 required headers, and — where practically detectable from the header
value alone — distinguishes missing / present / weak / deprecated
rather than a simple present/absent check.
"""

from __future__ import annotations

import uuid

from app.scanner.models import HeaderFinding, HeaderState, Severity

# Each entry: id, display name, severity if MISSING, OWASP category,
# description, recommendation, and an optional weakness checker.
#
# A weakness checker takes the raw header value (already known present)
# and returns a short reason string if it looks misconfigured, else None.


def _csp_weakness(value: str) -> str | None:
    lowered = value.lower()
    if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
        return "Policy allows 'unsafe-inline' / 'unsafe-eval', which weakens XSS protection."
    if "default-src *" in lowered or "default-src: *" in lowered.replace(" ", ": "):
        return "Policy uses a wildcard default-src, allowing content from any origin."
    return None


def _hsts_weakness(value: str) -> str | None:
    lowered = value.lower()
    if "max-age=0" in lowered:
        return "max-age=0 disables HSTS entirely."
    import re

    match = re.search(r"max-age=(\d+)", lowered)
    if match and int(match.group(1)) < 15552000:  # 180 days, a common minimum recommendation
        return f"max-age is set below the commonly recommended 180-day minimum ({match.group(1)}s)."
    return None


def _xfo_weakness(value: str) -> str | None:
    lowered = value.strip().lower()
    if lowered not in ("deny", "sameorigin") and not lowered.startswith("allow-from"):
        return f"Unrecognized/non-standard value '{value}'."
    return None


def _permissions_policy_weakness(value: str) -> str | None:
    if value.strip() == "":
        return "Header present but empty."
    return None


_HEADER_SPECS = {
    "content-security-policy": {
        "id": "SEC-001",
        "name": "Content-Security-Policy",
        "missing_severity": Severity.MEDIUM,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "description": "Controls which resources a browser is allowed to load, mitigating XSS and data-injection attacks.",
        "recommendation": "Define a Content-Security-Policy that restricts sources to known-trusted origins.",
        "weakness_check": _csp_weakness,
    },
    "strict-transport-security": {
        "id": "SEC-002",
        "name": "Strict-Transport-Security",
        "missing_severity": Severity.MEDIUM,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "description": "Ensures browsers only connect over HTTPS for this domain going forward.",
        "recommendation": "Enable HSTS with max-age >= 15552000 (180 days) and consider includeSubDomains.",
        "weakness_check": _hsts_weakness,
    },
    "x-frame-options": {
        "id": "SEC-003",
        "name": "X-Frame-Options",
        "missing_severity": Severity.MEDIUM,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "description": "Protects against clickjacking by controlling whether the page can be framed.",
        "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN.",
        "weakness_check": _xfo_weakness,
    },
    "x-content-type-options": {
        "id": "SEC-004",
        "name": "X-Content-Type-Options",
        "missing_severity": Severity.LOW,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "description": "Prevents browsers from MIME-sniffing a response away from its declared content type.",
        "recommendation": "Set X-Content-Type-Options: nosniff.",
        "weakness_check": lambda v: None if v.strip().lower() == "nosniff" else f"Unexpected value '{v}'.",
    },
    "referrer-policy": {
        "id": "SEC-005",
        "name": "Referrer-Policy",
        "missing_severity": Severity.LOW,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "description": "Controls how much referrer information is sent with outgoing requests.",
        "recommendation": "Set a Referrer-Policy such as strict-origin-when-cross-origin.",
        "weakness_check": lambda v: "Policy set to 'unsafe-url', which leaks full URLs cross-origin." if v.strip().lower() == "unsafe-url" else None,
    },
    "permissions-policy": {
        "id": "SEC-006",
        "name": "Permissions-Policy",
        "missing_severity": Severity.LOW,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "description": "Restricts which browser features/APIs (camera, geolocation, etc.) the page may use.",
        "recommendation": "Define a Permissions-Policy scoped to only the features actually needed.",
        "weakness_check": _permissions_policy_weakness,
    },
    "x-xss-protection": {
        "id": "SEC-007",
        "name": "X-XSS-Protection",
        # This header is deprecated in modern browsers; a strong CSP is the
        # real mitigation now. We do NOT treat its absence as a real gap.
        "missing_severity": None,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "description": "Legacy browser XSS filter control, deprecated and ignored by modern browsers (superseded by CSP).",
        "recommendation": "No action needed; rely on Content-Security-Policy instead. If present, it's safe to remove.",
        "weakness_check": None,
        "deprecated": True,
    },
}


def analyze_http_headers(headers: dict) -> list[HeaderFinding]:
    lowered_headers = {k.lower(): v for k, v in headers.items()}
    findings: list[HeaderFinding] = []

    for header_key, spec in _HEADER_SPECS.items():
        value = lowered_headers.get(header_key)

        if spec.get("deprecated"):
            # Informational either way — presence or absence is not a
            # security gap, but we still note it so reports are transparent.
            state = HeaderState.PRESENT if value else HeaderState.DEPRECATED_INFORMATIONAL
            findings.append(
                HeaderFinding(
                    id=str(uuid.uuid4()),
                    title=f"{spec['name']} (informational)",
                    category="Security Headers",
                    severity=Severity.INFO,
                    confidence="high",
                    description=spec["description"],
                    evidence=f"Header value: '{value}'" if value else "Header not present.",
                    recommendation=spec["recommendation"],
                    header_name=spec["name"],
                    state=state,
                    owasp_category=spec["owasp_category"],
                )
            )
            continue

        if value is None:
            findings.append(
                HeaderFinding(
                    id=str(uuid.uuid4()),
                    title=f"Missing {spec['name']}",
                    category="Security Headers",
                    severity=spec["missing_severity"],
                    confidence="high",
                    description=spec["description"],
                    evidence=f"Response does not contain the {spec['name']} header.",
                    recommendation=spec["recommendation"],
                    header_name=spec["name"],
                    state=HeaderState.MISSING,
                    owasp_category=spec["owasp_category"],
                )
            )
            continue

        weakness_check = spec.get("weakness_check")
        weakness_reason = weakness_check(value) if weakness_check else None

        if weakness_reason:
            findings.append(
                HeaderFinding(
                    id=str(uuid.uuid4()),
                    title=f"Weak {spec['name']} configuration",
                    category="Security Headers",
                    severity=Severity.LOW,
                    confidence="medium",
                    description=spec["description"],
                    evidence=f"Header value: '{value}'. Issue: {weakness_reason}",
                    recommendation=spec["recommendation"],
                    header_name=spec["name"],
                    state=HeaderState.WEAK,
                    owasp_category=spec["owasp_category"],
                )
            )
        else:
            findings.append(
                HeaderFinding(
                    id=str(uuid.uuid4()),
                    title=f"{spec['name']} present",
                    category="Security Headers",
                    severity=Severity.INFO,
                    confidence="high",
                    description=spec["description"],
                    evidence=f"Header value: '{value}'",
                    recommendation="No action needed.",
                    header_name=spec["name"],
                    state=HeaderState.PRESENT,
                    owasp_category=spec["owasp_category"],
                )
            )

    return findings
