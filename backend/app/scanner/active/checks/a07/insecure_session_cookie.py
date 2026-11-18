"""
A07:2021 - Identification and Authentication Failures.

No credential guessing, no brute force, no test-account interaction —
just inspecting the Set-Cookie header(s) from a single benign GET for
missing Secure/HttpOnly/SameSite attributes on anything that looks like
a session cookie. Directly observable from headers, so CONFIRMED is
appropriate when a flag really is absent.
"""

from __future__ import annotations

import uuid

import httpx

from app.scanner.active.checks.base import ActiveCheckContext, request_error
from app.scanner.active.evidence import build_evidence
from app.scanner.active.models import ActiveConfidence, ActiveFinding
from app.scanner.models import Severity

_SESSION_COOKIE_HINTS = ("session", "sid", "auth", "token")


def _looks_like_session_cookie(name: str) -> bool:
    lowered = name.lower()
    return any(hint in lowered for hint in _SESSION_COOKIE_HINTS)


class InsecureSessionCookieCheck:
    category = "A07"
    check_id = "a07-insecure-session-cookie"

    async def run(self, context: ActiveCheckContext) -> ActiveFinding | None:
        await context.budget.acquire()
        try:
            response = await context.http_client.get(
                context.target_url, timeout=context.limits.timeout_seconds
            )
        except httpx.HTTPError as exc:
            raise request_error(exc) from exc

        set_cookie_headers = response.headers.get_list("set-cookie")

        missing_flags: dict[str, list[str]] = {}
        for raw_cookie in set_cookie_headers:
            name = raw_cookie.split("=", 1)[0].strip()
            if not _looks_like_session_cookie(name):
                continue

            lowered = raw_cookie.lower()
            missing = []
            if "secure" not in lowered and context.target_url.startswith("https"):
                missing.append("Secure")
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            if "samesite" not in lowered:
                missing.append("SameSite")

            if missing:
                missing_flags[name] = missing

        if not missing_flags:
            return None

        cookie_name, missing = next(iter(missing_flags.items()))
        evidence = build_evidence(
            test_id=self.check_id,
            endpoint=str(response.request.url),
            observed_behavior=(
                f"Set-Cookie for '{cookie_name}' is missing: {', '.join(missing)}."
            ),
            request=response.request,
            response=response,
            include_body_snippet=False,
        )

        return ActiveFinding(
            id=str(uuid.uuid4()),
            module=self.check_id,
            owasp_category="A07:2021 - Identification and Authentication Failures",
            title="Session cookie missing security attributes",
            severity=Severity.MEDIUM,
            confidence=ActiveConfidence.CONFIRMED,
            description=(
                f"The cookie '{cookie_name}' (identified heuristically as session-related) "
                f"is missing the following attribute(s): {', '.join(missing)}. This can "
                "expose the cookie to theft via XSS (missing HttpOnly), transmission over "
                "plaintext HTTP (missing Secure), or CSRF (missing SameSite)."
            ),
            evidence=f"'{cookie_name}' missing: {', '.join(missing)}.",
            evidence_detail=evidence,
            recommendation=(
                "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on all session/auth cookies."
            ),
            affected_component=f"cookie '{cookie_name}'",
            detection_type="active_tested",
            test_id=self.check_id,
        )
