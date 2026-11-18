"""
Orchestrator tests (SRS section 17): verify that module failures are
isolated — one (or several) failing modules degrade the result rather
than crashing the whole scan, and the returned ScanResult always stays
fully structured and JSON-serializable.
"""

from app.scanner.models import DNSInfo, SSLInfo, WebsiteInfo, WhoisInfo
from app.scanner import orchestrator


def _patch_all_success(mocker):
    mocker.patch.object(
        orchestrator, "scan_http",
        return_value={
            "success": True,
            "status_code": 200,
            "final_url": "https://example.com/",
            "headers": {"content-security-policy": "default-src 'self'"},
            "server": "nginx",
            "response_time_ms": 42.0,
        },
    )
    mocker.patch.object(orchestrator, "resolve_ips", return_value=["93.184.216.34"])
    mocker.patch.object(
        orchestrator, "analyze_whois",
        return_value=WhoisInfo(available=True, registrar="Example Registrar"),
    )
    mocker.patch.object(
        orchestrator, "analyze_dns",
        return_value=DNSInfo(a=["93.184.216.34"]),
    )
    mocker.patch.object(
        orchestrator, "analyze_ssl",
        return_value=SSLInfo(applicable=True, valid=True, grade="A"),
    )


async def test_all_modules_succeed(mocker):
    _patch_all_success(mocker)

    result = await orchestrator.run_scan("https://example.com")

    assert result.status == "completed"
    assert result.module_errors == []
    assert result.whois.available is True
    assert result.dns.a == ["93.184.216.34"]
    assert result.ssl.grade == "A"
    assert result.features is not None
    assert set(result.owasp_coverage) == {f"A{i:02d}" for i in range(1, 11)}
    assert all(value in {"findings_reported", "assessed_no_findings", "module_error"}
               for value in result.owasp_coverage.values())
    # Must be JSON-serializable end to end.
    result.model_dump(mode="json")


async def test_one_module_fails_others_still_complete(mocker):
    _patch_all_success(mocker)
    mocker.patch.object(orchestrator, "analyze_whois", side_effect=RuntimeError("WHOIS server down"))

    result = await orchestrator.run_scan("https://example.com")

    assert result.status == "partial"
    assert any(e.module == "whois" for e in result.module_errors)
    # Unaffected modules still produced real data.
    assert result.dns.a == ["93.184.216.34"]
    assert result.ssl.grade == "A"
    assert result.whois.available is False  # fell back to the default


async def test_multiple_modules_fail_result_still_structured(mocker):
    _patch_all_success(mocker)
    mocker.patch.object(orchestrator, "analyze_whois", side_effect=RuntimeError("WHOIS down"))
    mocker.patch.object(orchestrator, "analyze_dns", side_effect=RuntimeError("DNS down"))
    mocker.patch.object(orchestrator, "analyze_ssl", side_effect=RuntimeError("TLS down"))

    result = await orchestrator.run_scan("https://example.com")

    assert result.status == "partial"
    failed_modules = {e.module for e in result.module_errors}
    assert {"whois", "dns", "ssl"}.issubset(failed_modules)
    # Result stays fully structured despite three module failures.
    assert isinstance(result.dns, DNSInfo)
    assert isinstance(result.ssl, SSLInfo)
    assert isinstance(result.whois, WhoisInfo)
    assert result.website_info is not None
    result.model_dump(mode="json")


async def test_owasp_coverage_marks_module_failure_without_failing_scan(mocker):
    _patch_all_success(mocker)
    from app.scanner.modules.owasp import registry

    def fail(_context):
        raise RuntimeError("module failed")

    mocker.patch.dict(registry.OWASP_ANALYZERS, {"A01": fail})
    result = await orchestrator.run_scan("https://example.com")
    assert result.status == "partial"
    assert any(e.module == "owasp_A01" for e in result.module_errors)
    assert result.owasp_coverage["A01"] == "module_error"
    assert result.owasp_coverage["A02"] in {"assessed_no_findings", "findings_reported"}


async def test_invalid_target_raises_before_any_module_runs(mocker):
    _patch_all_success(mocker)
    http_spy = mocker.patch.object(orchestrator, "scan_http")

    import pytest
    from app.scanner.exceptions import InvalidTargetError

    with pytest.raises(InvalidTargetError):
        await orchestrator.run_scan("ftp://example.com")

    http_spy.assert_not_called()


async def test_private_dns_answer_is_rejected_before_http_request(mocker):
    from app.scanner.exceptions import InvalidTargetError

    mocker.patch.object(
        orchestrator, "resolve_ips",
        side_effect=InvalidTargetError("Target hostname resolves to a private address."),
    )
    http_spy = mocker.patch.object(orchestrator, "scan_http")

    import pytest
    with pytest.raises(InvalidTargetError):
        await orchestrator.run_scan("https://example.com")

    http_spy.assert_not_called()
