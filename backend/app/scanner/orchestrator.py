"""
Scanner orchestrator (SRS section 11).

    ScanRequest
        -> URL Validator
        -> [Website Info | WHOIS | DNS | SSL/TLS | HTTP Headers]  (concurrent)
        -> OWASP Analyzer
        -> Feature generation
        -> Normalized ScanResult

Every module after validation runs independently: one module failing
or timing out is recorded in `module_errors` and does not prevent the
rest of the scan from completing.
"""

from __future__ import annotations

import asyncio
import socket
from datetime import datetime, timezone

from app.scanner.exceptions import InvalidTargetError
from app.scanner.http_scanner import scan_http
from app.scanner.models import (
    DNSInfo,
    ModuleError,
    ScanResult,
    ScanStatus,
    SSLInfo,
    WebsiteInfo,
    WhoisInfo,
)
from app.scanner.modules.dns_analyzer import analyze_dns
from app.scanner.modules.http_headers import analyze_http_headers
from app.scanner.modules.owasp.context import OwaspContext
from app.scanner.modules.owasp.registry import run_owasp_analysis_with_coverage
from app.scanner.modules.ssl_analyzer import analyze_ssl
from app.scanner.modules.website_info import build_website_info, resolve_ips
from app.scanner.modules.whois_analyzer import analyze_whois
from app.scanner.utils.features import generate_features
from app.scanner.validators.url_validator import validate_target

# Per-module time budgets. The SRS targets an overall ~30s scan; these
# are set so that even if several modules run close to their ceiling
# concurrently, the whole scan still lands well inside a safe margin.
_MODULE_TIMEOUTS = {
    "website_info": 12.0,
    "whois": 10.0,
    "dns": 8.0,
    "ssl": 10.0,
}


# OWASP categories whose passive analyzers read HTTP response data. If the HTTP
# request failed there is nothing to analyze, so they are reported as not
# assessed instead of being allowed to claim "no issues" or "missing headers".
_HTTP_DEPENDENT_CATEGORIES = {"A03", "A05", "A06", "A08"}

_MODULE_LIMITATIONS = {
    "http_fetch": (
        "The HTTP request to the target failed, so security headers, technology "
        "detection and the header-based OWASP categories (A03, A05, A06, A08) were not assessed."
    ),
    "whois": "WHOIS data could not be retrieved.",
    "dns": "DNS records could not be retrieved.",
    "dns_records": "Some DNS record lookups failed, so DNS data may be incomplete.",
    "ssl": "The TLS certificate could not be inspected.",
    "features": "Risk-prediction features could not be generated.",
}


def _describe(exc: BaseException) -> str:
    """httpx timeouts have an empty str(); always give the reader something."""
    return str(exc).strip() or type(exc).__name__


async def _run_module(name: str, coro, module_errors: list[ModuleError], default):
    """Run one module with a timeout, recording (not raising) any failure."""
    timeout = _MODULE_TIMEOUTS.get(name, 10.0)
    try:
        return await asyncio.wait_for(coro, timeout=timeout)
    except asyncio.TimeoutError:
        module_errors.append(ModuleError(module=name, message=f"Module timed out after {timeout}s."))
        return default
    except InvalidTargetError:
        raise
    except Exception as exc:  # noqa: BLE001 - module failures must never crash the scan
        module_errors.append(ModuleError(module=name, message=_describe(exc)))
        return default


async def run_scan(raw_target: str) -> ScanResult:
    started_at = datetime.now(timezone.utc)
    module_errors: list[ModuleError] = []

    # 1. Validation happens first and is NOT caught — an invalid target
    #    should fail fast with a clear reason, not produce a half-empty
    #    "scan".
    target = validate_target(raw_target)

    # 2. Resolve and validate every address before making an HTTP request.
    #    This also rejects hostnames that resolve into private/internal space.
    ips = await _run_module(
        "website_info", resolve_ips(target.hostname), module_errors, default=[]
    )
    if not ips:
        raise InvalidTargetError("Target hostname could not be resolved safely.")

    # 3. Fetch HTTP once; both website_info and header analysis reuse it.
    http_result = await _run_module(
        "http_fetch", scan_http(target.normalized_url, pinned_ips=ips), module_errors, default={"success": False}
    )

    http_ok = bool(http_result.get("success"))
    if not http_ok and not any(e.module == "http_fetch" for e in module_errors):
        # scan_http reports failures in its result instead of raising.
        module_errors.append(
            ModuleError(module="http_fetch", message=http_result.get("error") or "HTTP request failed.")
        )

    # A failed request has no headers. Analyzing {} would report every
    # security header as "missing" - a false finding - so skip it entirely.
    header_findings = analyze_http_headers(http_result.get("headers") or {}) if http_ok else []

    # 4. Run the remaining independent modules concurrently.
    whois_coro = analyze_whois(target.hostname)
    dns_coro = analyze_dns(target.hostname)
    ssl_coro = analyze_ssl(target.hostname, target.port, target.is_https, pinned_ips=ips)

    whois_info, dns_info, ssl_info = await asyncio.gather(
        _run_module("whois", whois_coro, module_errors, default=WhoisInfo(available=False)),
        _run_module("dns", dns_coro, module_errors, default=DNSInfo()),
        _run_module("ssl", ssl_coro, module_errors, default=SSLInfo(applicable=target.is_https, valid=None)),
    )

    # dns_analyzer records per-record failures instead of raising; surface them
    # (a missing record type or NXDOMAIN is an answer, not a failure).
    dns_failures = {
        record: reason
        for record, reason in dns_info.lookup_errors.items()
        if not reason.startswith("NXDOMAIN")
    }
    if dns_failures:
        module_errors.append(ModuleError(
            module="dns_records",
            message="DNS lookup failed for: " + ", ".join(f"{r} ({why})" for r, why in sorted(dns_failures.items())),
        ))

    website_info: WebsiteInfo = build_website_info(target.hostname, ips, http_result)

    # 4. OWASP analysis, built from everything gathered above.
    owasp_context = OwaspContext(
        target=target,
        website_info=website_info,
        whois=whois_info,
        dns=dns_info,
        ssl=ssl_info,
        header_findings=header_findings,
    )
    owasp_findings, owasp_coverage = run_owasp_analysis_with_coverage(owasp_context)

    # Categories whose input data is missing must say "not assessed", never
    # "no issues" (e.g. A02 would otherwise report "no TLS weaknesses" for a
    # certificate we never managed to read).
    not_assessed: set[str] = set()
    if not http_ok:
        not_assessed |= _HTTP_DEPENDENT_CATEGORIES
    if target.is_https and any(e.module == "ssl" for e in module_errors):
        not_assessed.add("A02")
    if not_assessed:
        owasp_findings = [f for f in owasp_findings if f.module[:3].upper() not in not_assessed]
        for category in not_assessed:
            if category in owasp_coverage and owasp_coverage[category] != "module_error":
                owasp_coverage[category] = "not_assessed"

    for category, state in owasp_coverage.items():
        if state == "module_error":
            module_errors.append(ModuleError(
                module=f"owasp_{category}",
                message="OWASP analyzer failed; this category was not assessed.",
            ))

    # 5. Deterministic feature generation for the future AI risk predictor.
    try:
        features = generate_features(
            header_findings=header_findings,
            owasp_findings=owasp_findings,
            ssl_info=ssl_info,
            whois_info=whois_info,
            dns_info=dns_info,
            website_info=website_info,
        )
    except Exception as exc:  # noqa: BLE001 - features are optional; never lose the scan over them
        features = None
        module_errors.append(ModuleError(module="features", message=_describe(exc)))

    # 6. Overall status: FAILED only when no data module worked at all;
    #    PARTIAL when something failed but other results were kept.
    failed_modules = {e.module for e in module_errors}
    data_modules = ["http_fetch", "whois", "dns"] + (["ssl"] if target.is_https else [])
    if all(m in failed_modules for m in data_modules):
        status = ScanStatus.FAILED
    elif module_errors:
        status = ScanStatus.PARTIAL
    else:
        status = ScanStatus.COMPLETED

    limitations = ["Passive scan only: results reflect observed responses and are not proof that no vulnerabilities exist."]
    for error in module_errors:
        if error.module in _MODULE_LIMITATIONS:
            limitations.append(_MODULE_LIMITATIONS[error.module])
        elif error.module.startswith("owasp_"):
            limitations.append(f"OWASP category {error.module[6:]} could not be assessed.")
    if not http_ok:
        limitations.append("Findings that depend on the website's response are unavailable for this scan.")
    limitations = list(dict.fromkeys(limitations))

    completed_at = datetime.now(timezone.utc)
    duration_ms = (completed_at - started_at).total_seconds() * 1000

    return ScanResult(
        status=status,
        target=target,
        website_info=website_info,
        whois=whois_info,
        dns=dns_info,
        ssl=ssl_info,
        header_findings=header_findings,
        owasp_findings=owasp_findings,
        owasp_coverage=owasp_coverage,
        features=features,
        module_errors=module_errors,
        limitations=limitations,
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=round(duration_ms, 2),
    )
