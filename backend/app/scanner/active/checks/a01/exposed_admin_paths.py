"""
A01:2021 - Broken Access Control.

Safe indicator check: request a small, well-known list of admin/management
paths with no credentials and see whether any return content instead of a
redirect/401/403/404. This can never CONFIRM broken access control (we
have no test accounts and don't know the app's intended auth model) — at
most it's POTENTIAL evidence worth a human look.
"""

from __future__ import annotations

import uuid

import httpx

from app.scanner.active.checks.base import ActiveCheckContext, ActiveCheckError, request_error
from app.scanner.active.evidence import build_evidence
from app.scanner.active.models import ActiveConfidence, ActiveFinding
from app.scanner.models import Severity

_CANDIDATE_PATHS = ["/admin", "/admin/dashboard", "/wp-admin", "/manage", "/console"]


class ExposedAdminPathsCheck:
    category = "A01"
    check_id = "a01-unauthenticated-admin-path"

    async def run(self, context: ActiveCheckContext) -> ActiveFinding | None:
        hits: list[tuple[str, httpx.Response]] = []
        failures: list[Exception] = []

        candidate_paths = list(_CANDIDATE_PATHS)
        for ep in getattr(context, "discovered_endpoints", []):
            p = getattr(ep, "path", "")
            if any(k in p.lower() for k in ("admin", "manage", "console", "dashboard")):
                if p not in candidate_paths:
                    candidate_paths.append(p)

        for path in candidate_paths:

            await context.budget.acquire()
            url = context.target_url.rstrip("/") + path
            try:
                response = await context.http_client.get(
                    url, timeout=context.limits.timeout_seconds, follow_redirects=False
                )
            except httpx.HTTPError as exc:
                failures.append(exc)
                continue

            if response.status_code == 200:
                hits.append((path, response))

        if not hits:
            if failures:
                # Some paths were never checked, so "nothing found" would be misleading.
                raise ActiveCheckError(
                    f"{len(failures)} of {len(_CANDIDATE_PATHS)} requests failed, so the result is "
                    f"inconclusive. First error: {request_error(failures[0])}"
                )
            return None

        path, response = hits[0]
        url = context.target_url.rstrip("/") + path
        evidence = build_evidence(
            test_id=self.check_id,
            endpoint=url,
            observed_behavior=(
                f"GET {path} returned HTTP 200 with no credentials supplied "
                f"({len(hits)} of {len(_CANDIDATE_PATHS)} candidate paths responded this way)."
            ),
            request=response.request,
            response=response,
            include_body_snippet=False,
        )

        return ActiveFinding(
            id=str(uuid.uuid4()),
            module=self.check_id,
            owasp_category="A01:2021 - Broken Access Control",
            title="Unauthenticated access to a common admin/management path",
            severity=Severity.MEDIUM,
            confidence=ActiveConfidence.POTENTIAL,
            description=(
                "One or more well-known admin/management paths returned HTTP 200 without "
                "any authentication. This is not proof of an access-control flaw — the page "
                "may be intentionally public or may itself enforce auth client-side — but it "
                "warrants manual review."
            ),
            evidence=f"{len(hits)} unauthenticated path(s) responded 200, e.g. {path}.",
            evidence_detail=evidence,
            recommendation=(
                "Confirm whether these paths are intended to be public. If not, enforce "
                "server-side authentication/authorization before any content is returned."
            ),
            affected_component=path,
            detection_type="active_tested",
            test_id=self.check_id,
        )
