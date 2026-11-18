"""
A06:2021 - Vulnerable and Outdated Components.

Only ever flags a component when the response discloses an explicit,
parseable version number, and only against a small local table of known
outdated thresholds — never claims a component is vulnerable solely
because a product name was detected without a version.
"""

from __future__ import annotations

import re
import uuid

import httpx

from app.scanner.active.checks.base import ActiveCheckContext, request_error
from app.scanner.active.evidence import build_evidence
from app.scanner.active.models import ActiveConfidence, ActiveFinding
from app.scanner.models import Severity

# product name pattern -> (min_safe_version, header where it's usually disclosed)
_VERSION_PATTERN = re.compile(r"(nginx|apache|php)[/ ]v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)

_MIN_SAFE_VERSION = {
    "nginx": (1, 25, 0),
    "apache": (2, 4, 58),
    "php": (8, 1, 0),
}


def _parse_version(version_str: str) -> tuple[int, ...]:
    parts = version_str.split(".")
    return tuple(int(p) for p in parts) + (0,) * (3 - len(parts))


class OutdatedServerBannerCheck:
    category = "A06"
    check_id = "a06-outdated-server-banner"

    async def run(self, context: ActiveCheckContext) -> ActiveFinding | None:
        await context.budget.acquire()
        try:
            response = await context.http_client.get(
                context.target_url, timeout=context.limits.timeout_seconds
            )
        except httpx.HTTPError as exc:
            raise request_error(exc) from exc

        banner = response.headers.get("server", "") + " " + response.headers.get(
            "x-powered-by", ""
        )
        match = _VERSION_PATTERN.search(banner)
        if not match:
            return None  # no explicit version disclosed -> nothing to correlate

        product = match.group(1).lower()
        version_str = match.group(2)
        min_safe = _MIN_SAFE_VERSION.get(product)
        if min_safe is None:
            return None

        if _parse_version(version_str) >= min_safe:
            return None  # version meets or exceeds the known-safe threshold

        evidence = build_evidence(
            test_id=self.check_id,
            endpoint=str(response.request.url),
            observed_behavior=f"Response disclosed '{product} {version_str}' via response headers.",
            request=response.request,
            response=response,
            include_body_snippet=False,
        )

        min_safe_str = ".".join(str(p) for p in min_safe)
        return ActiveFinding(
            id=str(uuid.uuid4()),
            module=self.check_id,
            owasp_category="A06:2021 - Vulnerable and Outdated Components",
            title=f"Outdated {product} version disclosed",
            severity=Severity.MEDIUM,
            confidence=ActiveConfidence.POTENTIAL,
            description=(
                f"The server discloses an explicit version ({product} {version_str}) that is "
                f"older than the reference safe threshold ({min_safe_str}). This is a "
                "point-in-time heuristic check, not a live CVE lookup — manual verification "
                "against current advisories is recommended."
            ),
            evidence=f"Disclosed version: {product} {version_str} (< {min_safe_str}).",
            evidence_detail=evidence,
            recommendation=f"Upgrade {product} to a current, supported release and suppress version disclosure in response headers.",
            affected_component=f"{product} (response headers)",
            detection_type="active_tested",
            test_id=self.check_id,
        )
