"""
A05:2021 - Security Misconfiguration.

A single, safe, read-only active check: request /.env and see whether
the server exposes it. One GET request, no exploitation, no state change.
"""

from __future__ import annotations

import re
import uuid

import httpx

from app.scanner.active.checks.base import ActiveCheckContext, request_error
from app.scanner.active.evidence import build_evidence
from app.scanner.active.models import ActiveConfidence, ActiveFinding
from app.scanner.models import Severity

_ENV_LINE_PATTERN = re.compile(r"^[A-Z_][A-Z0-9_]*\s*=.+$", re.MULTILINE)
_PATH = "/.env"


def _looks_like_dotenv(body: str) -> bool:
    if not body or "<html" in body.lower():
        return False
    return len(_ENV_LINE_PATTERN.findall(body)) >= 2  # require 2+ KEY=value lines


class ExposedEnvFileCheck:
    category = "A05"
    check_id = "a05-exposed-env-file"

    async def run(self, context: ActiveCheckContext) -> ActiveFinding | None:
        await context.budget.acquire()

        url = context.target_url.rstrip("/") + _PATH
        try:
            response = await context.http_client.get(url, timeout=context.limits.timeout_seconds)
        except httpx.HTTPError as exc:
            raise request_error(exc) from exc

        if not (response.status_code == 200 and _looks_like_dotenv(response.text)):
            return None

        evidence = build_evidence(
            test_id=self.check_id,
            endpoint=url,
            observed_behavior=(
                f"GET {_PATH} returned HTTP {response.status_code} with content matching "
                "a .env key=value format."
            ),
            request=response.request,
            response=response,
            include_body_snippet=False,  # env files may contain secrets — never store the body
        )

        return ActiveFinding(
            id=str(uuid.uuid4()),
            module=self.check_id,
            owasp_category="A05:2021 - Security Misconfiguration",
            title="Exposed .env file",
            severity=Severity.CRITICAL,
            confidence=ActiveConfidence.CONFIRMED,
            description=(
                f"The server returned what appears to be a .env configuration file at "
                f"{_PATH}, which commonly contains secrets such as database credentials "
                "or API keys."
            ),
            evidence=f"GET {_PATH} -> HTTP {response.status_code}, body matches dotenv format.",
            evidence_detail=evidence,
            recommendation=(
                "Remove .env (and similar dotfiles) from the web root, or configure the "
                "web server to deny access to dotfiles. Rotate any credentials that may "
                "have been exposed."
            ),
            affected_component=_PATH,
            detection_type="active_tested",
            test_id=self.check_id,
        )
