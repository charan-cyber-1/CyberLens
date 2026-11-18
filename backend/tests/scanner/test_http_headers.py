from app.scanner.models import HeaderState
from app.scanner.modules.http_headers import analyze_http_headers

_GOOD_HEADERS = {
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=()",
}


def test_all_headers_present_and_compliant():
    findings = analyze_http_headers(_GOOD_HEADERS)
    non_deprecated = [f for f in findings if f.state != HeaderState.DEPRECATED_INFORMATIONAL]
    assert all(f.state == HeaderState.PRESENT for f in non_deprecated)
    assert len(findings) == 7  # 6 tracked + 1 deprecated-informational


def test_all_headers_missing():
    findings = analyze_http_headers({})
    missing = [f for f in findings if f.state == HeaderState.MISSING]
    assert len(missing) == 6  # every tracked header except the deprecated one


def test_mixed_headers_some_present_some_missing():
    partial = {"content-security-policy": "default-src 'self'"}
    findings = analyze_http_headers(partial)
    states = {f.header_name: f.state for f in findings}
    assert states["Content-Security-Policy"] == HeaderState.PRESENT
    assert states["Strict-Transport-Security"] == HeaderState.MISSING


def test_weak_csp_detected():
    findings = analyze_http_headers(
        {"content-security-policy": "default-src 'self'; script-src 'unsafe-inline'"}
    )
    csp = next(f for f in findings if f.header_name == "Content-Security-Policy")
    assert csp.state == HeaderState.WEAK


def test_weak_hsts_short_max_age():
    findings = analyze_http_headers({"strict-transport-security": "max-age=60"})
    hsts = next(f for f in findings if f.header_name == "Strict-Transport-Security")
    assert hsts.state == HeaderState.WEAK


def test_deprecated_xss_protection_is_informational_not_penalized():
    findings_present = analyze_http_headers({"x-xss-protection": "1; mode=block"})
    findings_absent = analyze_http_headers({})
    xss_present = next(f for f in findings_present if f.header_name == "X-XSS-Protection")
    xss_absent = next(f for f in findings_absent if f.header_name == "X-XSS-Protection")
    assert xss_present.severity == "info"
    assert xss_absent.severity == "info"
