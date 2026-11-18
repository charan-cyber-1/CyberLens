"""
Passive SSL/TLS analysis.

Performs a standard TLS handshake (the same one any browser performs)
to read the server's certificate and negotiated protocol. No cipher
downgrade attempts, no protocol fuzzing, no active attacks — just
reading what the server already presents to any client.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from app.scanner.exceptions import ModuleExecutionError
from app.scanner.models import SSLInfo
from app.scanner.safe_http import UnsafeTargetError, resolve_public_ips
from app.scanner.utils.async_utils import run_blocking

_CONNECT_TIMEOUT_SECONDS = 8.0

# Protocols considered obsolete/weak if a server still offers them.
_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}

_DATE_FORMAT = "%b %d %H:%M:%S %Y %Z"


def _parse_cert_date(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, _DATE_FORMAT).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _name_from_tuple_seq(seq) -> str | None:
    """Certificate subject/issuer come back as a tuple-of-tuples structure."""
    if not seq:
        return None
    parts = []
    for rdn in seq:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def _fetch_certificate(hostname: str, port: int, pinned_ip: str) -> tuple[dict, str]:
    """Blocking: connect, complete a real TLS handshake, return (cert_dict, negotiated_protocol)."""
    context = ssl.create_default_context()
    with socket.create_connection((pinned_ip, port), timeout=_CONNECT_TIMEOUT_SECONDS) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            cert = tls_sock.getpeercert()
            protocol = tls_sock.version() or "unknown"
    return cert, protocol


def _grade(issues: list[str], protocol: str | None, days_until_expiry: int | None) -> str:
    # Expired, invalid chain, or hostname mismatch are disqualifying
    # regardless of anything else.
    if any("expired" in i or "mismatch" in i or "not yet valid" in i for i in issues):
        return "F"
    if protocol in _WEAK_PROTOCOLS:
        return "D"
    # Any other, less-specific issue we don't have a dedicated grade for.
    known_issue_markers = ("expires soon",)
    other_issues = [i for i in issues if not any(m in i for m in known_issue_markers)]
    if other_issues:
        return "C"
    if days_until_expiry is not None and days_until_expiry < 30:
        return "B"
    if protocol in ("TLSv1.3", "TLSv1.2"):
        return "A"
    return "B"


async def analyze_ssl(hostname: str, port: int, is_https: bool, pinned_ips: list[str] | None = None) -> SSLInfo:
    if not is_https:
        return SSLInfo(applicable=False)

    issues: list[str] = []

    try:
        ips = pinned_ips or await resolve_public_ips(hostname)
        cert, protocol = await run_blocking(_fetch_certificate, hostname, port, ips[0])
    except ssl.SSLCertVerificationError as exc:
        reason = str(exc).lower()
        if "hostname mismatch" in reason or "doesn't match" in reason:
            issues.append("Certificate hostname mismatch.")
        elif "expired" in reason:
            issues.append("Certificate has expired.")
        else:
            issues.append(f"Certificate verification failed: {exc}")
        return SSLInfo(applicable=True, valid=False, grade="F", issues=issues)
    except ssl.SSLError as exc:
        # The server answered but the TLS handshake itself failed: a real observation.
        issues.append(f"TLS handshake failed: {exc}")
        return SSLInfo(applicable=True, valid=False, grade="F", issues=issues)
    except (socket.timeout, socket.gaierror, ConnectionError, OSError, UnsafeTargetError) as exc:
        # We never reached the server, so we know nothing about its certificate.
        # Report a module error instead of a fake "invalid certificate" result.
        raise ModuleExecutionError(
            f"TLS connection could not be made: {str(exc).strip() or type(exc).__name__}"
        ) from exc

    issuer = _name_from_tuple_seq(cert.get("issuer"))
    subject = _name_from_tuple_seq(cert.get("subject"))
    valid_from = _parse_cert_date(cert.get("notBefore", ""))
    valid_to = _parse_cert_date(cert.get("notAfter", ""))

    now = datetime.now(timezone.utc)
    days_until_expiry = None
    if valid_to is not None:
        days_until_expiry = (valid_to - now).days
        if days_until_expiry < 0:
            issues.append("Certificate has expired.")
        elif days_until_expiry < 30:
            issues.append(f"Certificate expires soon ({days_until_expiry} days).")

    if valid_from is not None and valid_from > now:
        issues.append("Certificate is not yet valid.")

    if protocol in _WEAK_PROTOCOLS:
        issues.append(f"Server negotiated an obsolete protocol: {protocol}.")

    is_valid = not any(
        "expired" in i or "not yet valid" in i or "mismatch" in i for i in issues
    )

    return SSLInfo(
        applicable=True,
        valid=is_valid,
        issuer=issuer,
        subject=subject,
        valid_from=valid_from,
        valid_to=valid_to,
        days_until_expiry=days_until_expiry,
        protocol=protocol,
        grade=_grade(issues, protocol, days_until_expiry),
        issues=issues,
    )
