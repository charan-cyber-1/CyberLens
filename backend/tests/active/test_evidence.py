import httpx

from app.scanner.active.evidence import build_evidence


def _fake_response(headers: dict, body: str = "x" * 1000) -> httpx.Response:
    request = httpx.Request(
        "GET", "https://target.example/login", headers={"Authorization": "Bearer secret-token"}
    )
    return httpx.Response(
        200,
        headers=headers,
        text=body,
        request=request,
    )


def test_sensitive_request_headers_are_redacted():
    response = _fake_response(headers={"Set-Cookie": "session=abc123"})
    evidence = build_evidence(
        test_id="t1", endpoint="https://target.example/login", observed_behavior="test",
        request=response.request, response=response,
    )
    assert evidence.request.headers["authorization"] == "[redacted]"


def test_sensitive_response_headers_are_redacted():
    response = _fake_response(headers={"Set-Cookie": "session=abc123"})
    evidence = build_evidence(
        test_id="t1", endpoint="https://target.example/login", observed_behavior="test",
        request=response.request, response=response,
    )
    assert evidence.response.headers["set-cookie"] == "[redacted]"


def test_body_snippet_not_captured_unless_opted_in():
    response = _fake_response(headers={}, body="secret body content")
    evidence = build_evidence(
        test_id="t1", endpoint="https://target.example/login", observed_behavior="test",
        request=response.request, response=response, include_body_snippet=False,
    )
    assert evidence.response.body_snippet is None


def test_body_snippet_truncated_when_opted_in():
    response = _fake_response(headers={}, body="x" * 1000)
    evidence = build_evidence(
        test_id="t1", endpoint="https://target.example/login", observed_behavior="test",
        request=response.request, response=response, include_body_snippet=True,
    )
    assert len(evidence.response.body_snippet) <= 300


def test_evidence_without_request_or_response():
    evidence = build_evidence(
        test_id="t1", endpoint="https://target.example/", observed_behavior="no HTTP evidence needed"
    )
    assert evidence.request is None
    assert evidence.response is None
