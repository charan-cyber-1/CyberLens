from app.models.finding import Finding


def map_a05_findings(findings: list[Finding]) -> list[Finding]:
    mapped_findings = []

    for finding in findings:
        mapped_finding = finding.model_copy(
            update={
                "category": "A05: Security Misconfiguration"
            }
        )

        mapped_findings.append(mapped_finding)

    return mapped_findings