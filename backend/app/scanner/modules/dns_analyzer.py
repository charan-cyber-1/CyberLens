"""
Passive DNS analysis.

Performs standard, read-only DNS record lookups (A, AAAA, MX, NS, TXT,
SOA, CNAME) using dnspython's async resolver. This is exactly what any
DNS-aware browser or mail server does when visiting the site — no zone
transfers, brute forcing, or enumeration beyond these record types.
"""

from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver

from app.scanner.models import DNSInfo

_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
_LOOKUP_TIMEOUT_SECONDS = 5.0


def _format_rdata(record_type: str, rdata) -> str:
    if record_type == "MX":
        return f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}"
    if record_type == "TXT":
        return b"".join(rdata.strings).decode("utf-8", errors="replace")
    if record_type == "SOA":
        return (
            f"mname={rdata.mname.to_text().rstrip('.')} "
            f"rname={rdata.rname.to_text().rstrip('.')} "
            f"serial={rdata.serial}"
        )
    if record_type in ("NS", "CNAME"):
        return rdata.target.to_text().rstrip(".") if hasattr(rdata, "target") else str(rdata)
    return str(rdata)


async def _lookup_one(resolver: "dns.asyncresolver.Resolver", hostname: str, record_type: str):
    try:
        answer = await asyncio.wait_for(
            resolver.resolve(hostname, record_type), timeout=_LOOKUP_TIMEOUT_SECONDS
        )
        values = [_format_rdata(record_type, rdata) for rdata in answer]
        return record_type, values, None
    except dns.resolver.NXDOMAIN:
        return record_type, [], "NXDOMAIN: domain does not exist"
    except dns.resolver.NoAnswer:
        return record_type, [], None  # no record of this type — not an error
    except asyncio.TimeoutError:
        return record_type, [], "DNS lookup timed out"
    except dns.exception.DNSException as exc:
        return record_type, [], f"DNS error: {exc}"
    except Exception as exc:  # noqa: BLE001 - never let DNS quirks crash the scan
        return record_type, [], f"Unexpected DNS error: {exc}"


async def analyze_dns(hostname: str) -> DNSInfo:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = _LOOKUP_TIMEOUT_SECONDS

    results = await asyncio.gather(
        *[_lookup_one(resolver, hostname, rtype) for rtype in _RECORD_TYPES]
    )

    info = DNSInfo()
    field_map = {
        "A": "a",
        "AAAA": "aaaa",
        "MX": "mx",
        "NS": "ns",
        "TXT": "txt",
        "SOA": "soa",
        "CNAME": "cname",
    }

    for record_type, values, error in results:
        setattr(info, field_map[record_type], values)
        if error:
            info.lookup_errors[record_type] = error

    return info
