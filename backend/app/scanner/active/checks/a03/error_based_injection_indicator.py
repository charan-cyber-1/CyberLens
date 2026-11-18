"""
A03:2021 - Injection.

Baseline -> controlled test request -> response comparison -> confidence
scoring, per the "minimize false positives" requirement. A single benign
query parameter is requested twice: once with an ordinary value (baseline)
and once with a single quote appended (test). A finding is only raised if
the test response contains a recognizable database error signature AND
the baseline response did not — never on an error string alone, since a
site legitimately showing "error" text for any odd input would otherwise
false-positive.
"""

from __future__ import annotations

import re
import uuid

import httpx

from app.scanner.active.checks.base import ActiveCheckContext, request_error
from app.scanner.active.evidence import build_evidence
from app.scanner.active.models import ActiveConfidence, ActiveFinding
from app.scanner.models import Severity

_PROBE_PARAM = "q"
_BASELINE_VALUE = "cyberlens-probe"
_TEST_VALUE = "cyberlens-probe'"

_DB_ERROR_SIGNATURES = [
    re.compile(r"sql syntax.*mysql", re.IGNORECASE),
    re.compile(r"unclosed quotation mark", re.IGNORECASE),  # SQL Server
    re.compile(r"quoted string not properly terminated", re.IGNORECASE),  # Oracle
    re.compile(r"pg_query\(\)|postgresql.*error", re.IGNORECASE),
    re.compile(r"sqlite3\.OperationalError|sqlite_error", re.IGNORECASE),
    re.compile(r"ORA-\d{5}"),  # Oracle error codes
]


def _matches_db_error(body: str) -> bool:
    return any(pattern.search(body) for pattern in _DB_ERROR_SIGNATURES)


class ErrorBasedInjectionIndicatorCheck:
    category = "A03"
    check_id = "a03-error-based-injection-indicator"

    async def run(self, context: ActiveCheckContext) -> ActiveFinding | None:
        base_url = context.target_url.rstrip("/")
        probe_url = base_url
        probe_param = _PROBE_PARAM

        # If discovery found endpoints with parameters, prioritize probing a discovered parameter
        for ep in getattr(context, "discovered_endpoints", []):
            q_params = [
                p.name for p in ep.parameters
                if getattr(getattr(p, "location", None), "value", getattr(p, "location", None)) == "query"
            ]
            if q_params:
                probe_url = ep.url.split("?")[0]
                probe_param = q_params[0]
                break


        await context.budget.acquire()
        try:
            baseline = await context.http_client.get(
                probe_url,
                params={probe_param: _BASELINE_VALUE},
                timeout=context.limits.timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise request_error(exc) from exc

        await context.budget.acquire()
        try:
            test = await context.http_client.get(
                probe_url,
                params={probe_param: _TEST_VALUE},
                timeout=context.limits.timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise request_error(exc) from exc


        baseline_has_error = _matches_db_error(baseline.text)
        test_has_error = _matches_db_error(test.text)

        if not (test_has_error and not baseline_has_error):
            return None  # no differential signal -> no finding

        evidence = build_evidence(
            test_id=self.check_id,
            endpoint=str(test.request.url),
            observed_behavior=(
                "The test request (value with a trailing single quote) produced a "
                "database error signature that the baseline request (same value, no "
                "quote) did not."
            ),
            request=test.request,
            response=test,
            include_body_snippet=True,  # a DB error string is the whole point of this evidence
            comparison=(
                f"baseline_status={baseline.status_code}, baseline_error_signature=False; "
                f"test_status={test.status_code}, test_error_signature=True"
            ),
        )

        return ActiveFinding(
            id=str(uuid.uuid4()),
            module=self.check_id,
            owasp_category="A03:2021 - Injection",
            title="Possible SQL injection (error-based indicator)",
            severity=Severity.HIGH,
            confidence=ActiveConfidence.POTENTIAL,
            description=(
                "Appending a single quote to a request parameter produced a database "
                "error message that did not appear in the equivalent baseline request. "
                "This is a strong indicator of unsanitized input reaching a database "
                "query, but confirming exploitability requires manual verification."
            ),
            evidence=(
                "Differential response: baseline clean, test triggered a DB error signature."
            ),
            evidence_detail=evidence,
            recommendation=(
                "Use parameterized queries / prepared statements for all database access, "
                "and ensure error messages are not reflected back to clients in production."
            ),
            affected_component=f"parameter '{probe_param}' on {probe_url}",
            detection_type="active_tested",
            test_id=self.check_id,
        )
