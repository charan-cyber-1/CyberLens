from app.models.finding import Finding


SECURITY_HEADERS = {
    "content-security-policy": {
        "id": "SEC-001",
        "name": "Content-Security-Policy",
        "severity": "medium",
        "description": (
            "Helps control which resources a browser is allowed to load."
        ),
        "recommendation": (
            "Define and deploy an appropriate Content-Security-Policy."
        ),
    },
    "strict-transport-security": {
        "id": "SEC-002",
        "name": "Strict-Transport-Security",
        "severity": "medium",
        "description": (
            "Helps ensure browsers use HTTPS for future connections."
        ),
        "recommendation": (
            "Enable HSTS with an appropriate max-age and policy."
        ),
    },
    "x-content-type-options": {
        "id": "SEC-003",
        "name": "X-Content-Type-Options",
        "severity": "low",
        "description": (
            "Helps prevent MIME-type sniffing."
        ),
        "recommendation": (
            "Set X-Content-Type-Options to nosniff."
        ),
    },
    "x-frame-options": {
        "id": "SEC-004",
        "name": "X-Frame-Options",
        "severity": "medium",
        "description": (
            "Helps protect pages from unwanted framing."
        ),
        "recommendation": (
            "Configure an appropriate framing policy."
        ),
    },
    "referrer-policy": {
        "id": "SEC-005",
        "name": "Referrer-Policy",
        "severity": "low",
        "description": (
            "Controls how much referrer information browsers send."
        ),
        "recommendation": (
            "Configure an appropriate Referrer-Policy."
        ),
    },
    "permissions-policy": {
        "id": "SEC-006",
        "name": "Permissions-Policy",
        "severity": "low",
        "description": (
            "Controls access to selected browser features."
        ),
        "recommendation": (
            "Define a Permissions-Policy appropriate for the application."
        ),
    },
}


def analyze_security_headers(headers) -> list[Finding]:
    findings = []

    for header_key, info in SECURITY_HEADERS.items():

        value = headers.get(header_key)

        if value:
            continue

        finding = Finding(
            id=info["id"],
            title=f"Missing {info['name']}",
            category="Security Headers",
            severity=info["severity"],
            confidence="high",
            description=info["description"],
            evidence=f"Response does not contain the {info['name']} header.",
            recommendation=info["recommendation"],
        )

        findings.append(finding)

    return findings