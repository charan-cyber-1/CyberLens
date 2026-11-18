"""
A10:2021 - Server-Side Request Forgery (SSRF).

Deliberately conservative. Real SSRF confirmation requires an
out-of-band canary listener to observe whether the target made an
outbound request on our behalf — infrastructure this framework does not
have, and building one is out of scope for a safe default check. This
check ONLY inspects the homepage's own markup for parameter names
commonly associated with SSRF (url=, callback=, webhook=, ...) and
reports their presence as a POTENTIAL area worth manual/OOB testing.
It never submits a URL payload anywhere and never attempts to reach
any third-party or internal host other than the authorized target itself.
"""

from __future__ import annotations

import re
import uuid

import httpx

from app.scanner.active.checks.base import ActiveCheckContext, request_error
from app.scanner.active.evidence import build_evidence
from app.scanner.active.models import ActiveConfidence, ActiveFinding
from app.scanner.models import Severity

_SSRF_PARAM_NAMES = ("url", "callback", "webhook", "redirect", "target", "fetch", "src", "next")
_PARAM_PATTERN = re.compile(
    r"[?&](" + "|".join(_SSRF_PARAM_NAMES) + r")=", re.IGNORECASE
)


class SSRFParameterIndicatorCheck:
    category = "A10"
    check_id = "a10-ssrf-parameter-indicator"

    async def run(self, context: ActiveCheckContext) -> ActiveFinding | None:
        await context.budget.acquire()
        try:
            response = await context.http_client.get(
                context.target_url, timeout=context.limits.timeout_seconds
            )
        except httpx.HTTPError as exc:
            raise request_error(exc) from exc

        matches_set = {m.group(1).lower() for m in _PARAM_PATTERN.finditer(response.text[:200_000])}
        for ep in getattr(context, "discovered_endpoints", []):
            for p in getattr(ep, "parameters", []):
                pname = getattr(p, "name", "").lower()
                if pname in _SSRF_PARAM_NAMES:
                    matches_set.add(pname)
        for form in getattr(context, "discovered_forms", []):
            for p in getattr(form, "inputs", []):
                pname = getattr(p, "name", "").lower()
                if pname in _SSRF_PARAM_NAMES:
                    matches_set.add(pname)

        matches = sorted(matches_set)
        if not matches:
            return None


        evidence = build_evidence(
            test_id=self.check_id,
            endpoint=str(response.request.url),
            observed_behavior=(
                f"Homepage markup references parameter name(s) commonly associated with "
                f"server-side URL fetching: {', '.join(matches)}."
            ),
            request=response.request,
            response=response,
            include_body_snippet=False,
        )

        return ActiveFinding(
            id=str(uuid.uuid4()),
            module=self.check_id,
            owasp_category="A10:2021 - Server-Side Request Forgery (SSRF)",
            title="SSRF-relevant parameter name(s) present",
            severity=Severity.LOW,
            confidence=ActiveConfidence.POTENTIAL,
            description=(
                f"The page references parameter(s) ({', '.join(matches)}) whose names are "
                "commonly used for server-side URL fetching (webhooks, image proxies, "
                "link previews, etc.). This is not evidence of an actual SSRF vulnerability — "
                "confirming that requires out-of-band canary testing with an endpoint the "
                "tester controls, which this passive-safe check deliberately does not perform."
            ),
            evidence=f"Parameter name(s) found: {', '.join(matches)}.",
            evidence_detail=evidence,
            recommendation=(
                "If any of these parameters cause the server to fetch a URL, validate "
                "against an allowlist of destinations and block requests to private/"
                "loopback address ranges before performing a full SSRF assessment with "
                "an out-of-band canary."
            ),
            affected_component=f"parameter(s): {', '.join(matches)}",
            detection_type="active_tested",
            test_id=self.check_id,
        )
