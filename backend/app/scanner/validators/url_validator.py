"""
Target URL validation.

Runs before every scan module. Only http/https URLs with a resolvable
hostname shape are accepted; the scanner never touches non-web schemes,
IP-literal loopback/link-local targets, or malformed input.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from app.scanner.exceptions import InvalidTargetError
from app.scanner.models import ValidatedTarget

ALLOWED_SCHEMES = {"http", "https"}

# CyberLens is a passive PUBLIC website scanner. We refuse to target
# loopback, link-local, and private-network addresses so it can't be
# used to probe internal infrastructure (see SRS section 3 & 18).
_DISALLOWED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def _is_disallowed_ip(hostname: str) -> bool:
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        return False  # it's a hostname, not a literal IP — fine
    return any(addr in net for net in _DISALLOWED_NETWORKS)


def validate_target(raw_input: str) -> ValidatedTarget:
    """
    Validate and normalize a scan target.

    Raises InvalidTargetError with a human-readable reason on any
    validation failure. Callers (the orchestrator / API layer) decide
    how to surface that to the user.
    """
    if not raw_input or not raw_input.strip():
        raise InvalidTargetError("Target URL is empty.")

    candidate = raw_input.strip()

    # Require an explicit scheme; don't guess http:// vs https:// for
    # the caller, since that would change what's actually being scanned.
    parsed = urlparse(candidate)

    if not parsed.scheme:
        raise InvalidTargetError(
            "URL is missing a scheme. Use http:// or https://."
        )

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidTargetError(
            f"Unsupported scheme '{scheme}'. Only http and https are allowed."
        )

    hostname = parsed.hostname
    if not hostname:
        raise InvalidTargetError("URL does not contain a valid hostname.")

    hostname = hostname.lower()

    if "." not in hostname and hostname != "localhost":
        # Allow single-label hosts only if they're clearly not meant to
        # resolve publicly is out of scope — reject bare hostnames since
        # a passive public scanner has nothing useful to do with them.
        raise InvalidTargetError(
            f"'{hostname}' does not look like a public domain name."
        )

    if hostname == "localhost" or _is_disallowed_ip(hostname):
        raise InvalidTargetError(
            "Target resolves to a private, loopback, or link-local address. "
            "CyberLens only scans public websites."
        )

    port = parsed.port or (443 if scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise InvalidTargetError(f"Invalid port: {port}")

    path = parsed.path or "/"

    normalized_url = f"{scheme}://{hostname}"
    if parsed.port and not (
        (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    ):
        normalized_url += f":{port}"
    normalized_url += path
    if parsed.query:
        normalized_url += f"?{parsed.query}"

    return ValidatedTarget(
        raw_input=raw_input,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        is_https=(scheme == "https"),
        path=path,
    )
