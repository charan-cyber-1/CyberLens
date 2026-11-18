"""Shared input passed to every OWASP category analyzer."""

from __future__ import annotations

from dataclasses import dataclass

from app.scanner.models import (
    DNSInfo,
    HeaderFinding,
    SSLInfo,
    ValidatedTarget,
    WebsiteInfo,
    WhoisInfo,
)


@dataclass(frozen=True)
class OwaspContext:
    target: ValidatedTarget
    website_info: WebsiteInfo | None
    whois: WhoisInfo | None
    dns: DNSInfo | None
    ssl: SSLInfo | None
    header_findings: list[HeaderFinding]
