"""
Passive website information collection.

Reuses the existing app.scanner.http_scanner.scan_http() for the HTTP
request itself (preserving its behavior), then layers on DNS-based IP
resolution and conservative, evidence-only technology detection.
"""

from __future__ import annotations

from app.scanner.http_scanner import scan_http
from app.scanner.exceptions import InvalidTargetError
from app.scanner.safe_http import resolve_public_ips, UnsafeTargetError
from app.scanner.models import TechConfidence, TechnologyDetection, WebsiteInfo


async def resolve_ips(hostname: str) -> list[str]:
    try:
        return await resolve_public_ips(hostname)
    except UnsafeTargetError as exc:
        raise InvalidTargetError(str(exc)) from exc


def _detect_technologies(headers: dict) -> list[TechnologyDetection]:
    """
    Conservative, header-evidence-only technology detection.

    We only ever report what's explicitly stated by the server; we never
    infer a technology purely because it's "commonly associated with"
    something else (per SRS section 4).
    """
    technologies: list[TechnologyDetection] = []
    lowered = {k.lower(): v for k, v in headers.items()}

    server = lowered.get("server")
    if server:
        technologies.append(
            TechnologyDetection(
                name=server,
                category="web_server",
                confidence=TechConfidence.DETECTED,
                evidence=f"Server header: '{server}'",
            )
        )

    powered_by = lowered.get("x-powered-by")
    if powered_by:
        technologies.append(
            TechnologyDetection(
                name=powered_by,
                category="framework",
                confidence=TechConfidence.DETECTED,
                evidence=f"X-Powered-By header: '{powered_by}'",
            )
        )

    generator = lowered.get("x-generator")
    if generator:
        technologies.append(
            TechnologyDetection(
                name=generator,
                category="cms",
                confidence=TechConfidence.DETECTED,
                evidence=f"X-Generator header: '{generator}'",
            )
        )

    return technologies


def build_website_info(hostname: str, ips: list[str], http_result: dict) -> WebsiteInfo:
    """
    Pure builder: turns an already-fetched http_scanner result (+ resolved
    IPs) into a WebsiteInfo. Kept separate from I/O so the orchestrator can
    fetch HTTP once and reuse it for both website info and header analysis.
    """
    if not http_result.get("success"):
        # HTTP failed outright — still return what we know (IPs, domain)
        # rather than raising; a dead site is a valid, informative result.
        return WebsiteInfo(
            domain=hostname,
            ip_addresses=ips,
            http_status=None,
            server_banner=None,
            final_url=None,
            response_time_ms=None,
            technologies=[],
        )

    headers = http_result.get("headers", {}) or {}

    return WebsiteInfo(
        domain=hostname,
        ip_addresses=ips,
        hosting_org=None,  # would require an external IP-org lookup service; out of scope
        http_status=http_result.get("status_code"),
        server_banner=http_result.get("server"),
        final_url=http_result.get("final_url"),
        response_time_ms=http_result.get("response_time_ms"),
        technologies=_detect_technologies(headers),
    )


async def analyze_website_info(hostname: str, normalized_url: str) -> WebsiteInfo:
    """Standalone I/O wrapper (used directly in tests / ad-hoc calls)."""
    ips = await resolve_ips(hostname)
    http_result = await scan_http(normalized_url, pinned_ips=ips)
    return build_website_info(hostname, ips, http_result)
