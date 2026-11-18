
"""
Passive WHOIS analysis.

Extracts the registrable domain before performing WHOIS lookups.
WHOIS failures remain isolated to this module.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit

import tldextract

from app.scanner.exceptions import ModuleExecutionError
from app.scanner.models import WhoisInfo
from app.scanner.utils.async_utils import run_blocking


# Use the bundled Public Suffix List snapshot.
# This avoids downloading the suffix list during a scan.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_PRIVACY_MARKERS = (
    "privacy",
    "redacted",
    "whoisguard",
    "protected",
    "not disclosed",
    "data protected",
)


def _normalize_hostname(value: str) -> str | None:
    """Extract and normalize a hostname from a URL or hostname string."""
    if not value:
        return None

    value = value.strip()

    if "://" not in value:
        value = "//" + value

    try:
        hostname = urlsplit(value).hostname
    except ValueError:
        return None

    if not hostname:
        return None

    return hostname.rstrip(".").lower()


def _registrable_domain(hostname: str) -> str | None:
    """Return the registrable domain, excluding subdomains and paths."""
    host = _normalize_hostname(hostname)

    if not host:
        return None

    # WHOIS lookups are not applicable to IP addresses.
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass

    extracted = _TLD_EXTRACTOR(host)

    return extracted.top_domain_under_public_suffix or None


def _first(value):
    """Normalize WHOIS scalar/list values."""
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v]
    return [str(value)]


def _as_datetime(value) -> datetime | None:
    value = _first(value)

    if value is None:
        return None

    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(
            tzinfo=timezone.utc
        )

    return None


def _looks_privacy_protected(
    registrar: str | None,
    raw_text: str | None,
) -> bool | None:
    haystack = " ".join(
        filter(None, [registrar or "", raw_text or ""])
    ).lower()

    if not haystack:
        return None

    return any(
        marker in haystack for marker in _PRIVACY_MARKERS
    )


def _lookup(domain: str):
    import whois

    return whois.whois(domain)


async def analyze_whois(hostname: str) -> WhoisInfo:
    domain = _registrable_domain(hostname)

    # No valid registrable domain, such as an IP address.
    if not domain:
        return WhoisInfo(available=False)

    try:
        record = await run_blocking(_lookup, domain)

    except Exception as exc:
        raise ModuleExecutionError(
            f"WHOIS lookup failed for {domain}: {exc}"
        ) from exc

    if record is None:
        return WhoisInfo(available=False)

    registrar = _first(
        getattr(record, "registrar", None)
    )

    created_date = _as_datetime(
        getattr(record, "creation_date", None)
    )

    expiry_date = _as_datetime(
        getattr(record, "expiration_date", None)
    )

    nameservers = _as_list(
        getattr(record, "name_servers", None)
    )

    domain_status = _as_list(
        getattr(record, "status", None)
    )

    raw_text = getattr(record, "text", None)

    domain_age_days = None

    if created_date is not None:
        now = datetime.now(timezone.utc)
        domain_age_days = max(
            (now - created_date).days, 0
        )

    has_any_data = any([
        registrar,
        created_date,
        expiry_date,
        nameservers,
        domain_status,
    ])

    return WhoisInfo(
        registrar=registrar,
        created_date=created_date,
        expiry_date=expiry_date,
        domain_age_days=domain_age_days,
        domain_status=domain_status,
        nameservers=[
            ns.lower() for ns in nameservers
        ],
        privacy_protected=_looks_privacy_protected(
            registrar, raw_text
        ),
        available=has_any_data,
    )
