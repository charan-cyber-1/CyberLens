"""
Builds ActiveEvidence objects from real HTTP request/response data,
safely. Sensitive headers are stripped before anything is stored, and
response bodies are never captured in full.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

import httpx

from app.scanner.active.models import ActiveEvidence, RequestMetadata, ResponseMetadata

_SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
    "x-auth-token",
}

_MAX_BODY_SNIPPET_CHARS = 300


def _redact_headers(headers) -> dict[str, str]:
    return {
        key: ("[redacted]" if key.lower() in _SENSITIVE_HEADERS else value)
        for key, value in dict(headers).items()
    }


def build_evidence(
    test_id: str,
    endpoint: str,
    observed_behavior: str,
    *,
    request: Optional[httpx.Request] = None,
    response: Optional[httpx.Response] = None,
    include_body_snippet: bool = False,
    comparison: Optional[str] = None,
) -> ActiveEvidence:
    request_meta = None
    if request is not None:
        request_meta = RequestMetadata(
            method=request.method,
            url=str(request.url),
            headers=_redact_headers(request.headers),
        )

    response_meta = None
    if response is not None:
        body_snippet = None
        if include_body_snippet:
            try:
                body_snippet = response.text[:_MAX_BODY_SNIPPET_CHARS]
            except Exception:  # noqa: BLE001 - body may not be decodable; skip rather than fail
                body_snippet = None

        elapsed_ms = None
        try:
            if response.elapsed:
                elapsed_ms = response.elapsed.total_seconds() * 1000
        except RuntimeError:
            elapsed_ms = None  # response wasn't read/closed through a live request cycle

        response_meta = ResponseMetadata(
            status_code=response.status_code,
            headers=_redact_headers(response.headers),
            elapsed_ms=elapsed_ms,
            body_snippet=body_snippet,
        )

    return ActiveEvidence(
        test_id=test_id,
        endpoint=endpoint,
        request=request_meta,
        response=response_meta,
        observed_behavior=observed_behavior,
        comparison=comparison,
        captured_at=datetime.now(timezone.utc),
    )
