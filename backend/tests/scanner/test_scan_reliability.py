"""
Step 2 (scan reliability), passive scanner. All network access is mocked.

A failed request must be reported as a module error, never as "headers are
missing" or "no issues", and results from modules that worked must survive.
"""

import asyncio

import httpx

from app.scanner import orchestrator
from app.scanner.models import DNSInfo, SSLInfo, WhoisInfo

_HTTP_OK = {
    "success": True,
    "status_code": 200,
    "final_url": "https://example.com/",
    "headers": {"content-security-policy": "default-src 'self'"},
    "server": "nginx",
    "response_time_ms": 42.0,
}


def _patch_modules(mocker, http=None, ssl=None):
    mocker.patch.object(orchestrator, "resolve_ips", return_value=["93.184.216.34"])
    mocker.patch.object(orchestrator, "scan_http", return_value=http if http is not None else _HTTP_OK)
    mocker.patch.object(orchestrator, "analyze_whois", return_value=WhoisInfo(available=True, registrar="Reg"))
    mocker.patch.object(orchestrator, "analyze_dns", return_value=DNSInfo(a=["93.184.216.34"]))
    mocker.patch.object(
        orchestrator, "analyze_ssl",
        return_value=ssl or SSLInfo(applicable=True, valid=True, grade="A"),
    )


async def test_failed_http_request_creates_no_fake_missing_header_findings(mocker):
    _patch_modules(mocker, http={"success": False, "error": "ConnectTimeout"})

    result = await orchestrator.run_scan("https://example.com")

    assert result.header_findings == []
    assert not [f for f in result.owasp_findings if f.module.startswith("a05")]
    assert not any(f.title.startswith("Missing") for f in result.owasp_findings)
    assert result.owasp_coverage["A05"] == "not_assessed"
    assert result.status == "partial"
    http_errors = [e for e in result.module_errors if e.module == "http_fetch"]
    assert [e.message for e in http_errors] == ["ConnectTimeout"]
    assert any("HTTP request" in text for text in result.limitations)


async def test_results_from_working_modules_are_kept_when_http_fails(mocker):
    _patch_modules(mocker, http={"success": False, "error": "refused"})

    result = await orchestrator.run_scan("https://example.com")

    assert result.dns.a == ["93.184.216.34"]
    assert result.ssl.grade == "A"
    assert result.whois.registrar == "Reg"
    assert result.website_info.ip_addresses == ["93.184.216.34"]


async def test_successful_response_still_reports_genuinely_missing_headers(mocker):
    _patch_modules(mocker)

    result = await orchestrator.run_scan("https://example.com")

    missing = {f.header_name for f in result.header_findings if f.state.value == "missing"}
    assert "Strict-Transport-Security" in missing
    assert result.status == "completed"
    assert result.module_errors == []


async def test_http_exception_is_recorded_with_a_readable_message(mocker):
    _patch_modules(mocker)
    # httpx timeouts have an empty str(); the report must still say something.
    mocker.patch.object(orchestrator, "scan_http", side_effect=httpx.ReadTimeout(""))

    result = await orchestrator.run_scan("https://example.com")

    error = next(e for e in result.module_errors if e.module == "http_fetch")
    assert error.message == "ReadTimeout"
    assert result.header_findings == []


async def test_module_timeout_is_recorded_and_other_modules_survive(mocker):
    _patch_modules(mocker)

    async def slow_whois(_hostname):
        await asyncio.sleep(5)

    mocker.patch.object(orchestrator, "analyze_whois", slow_whois)
    mocker.patch.dict(orchestrator._MODULE_TIMEOUTS, {"whois": 0.01})

    result = await orchestrator.run_scan("https://example.com")

    error = next(e for e in result.module_errors if e.module == "whois")
    assert "timed out" in error.message
    assert result.status == "partial"
    assert result.dns.a == ["93.184.216.34"]


async def test_all_data_modules_failing_marks_the_scan_failed(mocker):
    _patch_modules(mocker, http={"success": False, "error": "refused"})
    mocker.patch.object(orchestrator, "analyze_whois", side_effect=RuntimeError("whois down"))
    mocker.patch.object(orchestrator, "analyze_dns", side_effect=RuntimeError("dns down"))
    mocker.patch.object(orchestrator, "analyze_ssl", side_effect=RuntimeError("tls down"))

    result = await orchestrator.run_scan("https://example.com")

    assert result.status == "failed"
    assert {"http_fetch", "whois", "dns", "ssl"} <= {e.module for e in result.module_errors}
    result.model_dump(mode="json")  # still a structured, serializable result


async def test_http_only_target_does_not_need_tls_to_fail_for_failed_status(mocker):
    _patch_modules(mocker, http={"success": False, "error": "refused"}, ssl=SSLInfo(applicable=False))
    mocker.patch.object(orchestrator, "analyze_whois", side_effect=RuntimeError("whois down"))
    mocker.patch.object(orchestrator, "analyze_dns", side_effect=RuntimeError("dns down"))

    result = await orchestrator.run_scan("http://example.com")

    assert result.status == "failed"


async def test_dns_lookup_failures_are_reported_but_nxdomain_is_not(mocker):
    _patch_modules(mocker)
    mocker.patch.object(
        orchestrator, "analyze_dns",
        return_value=DNSInfo(a=["93.184.216.34"], lookup_errors={"MX": "DNS lookup timed out"}),
    )
    result = await orchestrator.run_scan("https://example.com")
    error = next(e for e in result.module_errors if e.module == "dns_records")
    assert "MX" in error.message
    assert result.status == "partial"
    assert result.dns.a == ["93.184.216.34"]

    mocker.patch.object(
        orchestrator, "analyze_dns",
        return_value=DNSInfo(lookup_errors={"A": "NXDOMAIN: domain does not exist"}),
    )
    result = await orchestrator.run_scan("https://example.com")
    assert not any(e.module == "dns_records" for e in result.module_errors)


async def test_feature_generation_failure_does_not_lose_the_scan(mocker):
    _patch_modules(mocker)
    mocker.patch.object(orchestrator, "generate_features", side_effect=RuntimeError("boom"))

    result = await orchestrator.run_scan("https://example.com")

    assert result.features is None
    assert result.status == "partial"
    assert any(e.module == "features" for e in result.module_errors)
    assert result.header_findings  # the real results are still there


async def test_limitations_always_state_that_a_passive_scan_is_not_proof(mocker):
    _patch_modules(mocker)

    result = await orchestrator.run_scan("https://example.com")

    assert any("not proof" in text for text in result.limitations)


async def test_failed_tls_check_does_not_produce_a_fake_a02_pass(mocker):
    _patch_modules(mocker)
    mocker.patch.object(orchestrator, "analyze_ssl", side_effect=ConnectionError("refused"))

    result = await orchestrator.run_scan("https://example.com")

    assert any(e.module == "ssl" for e in result.module_errors)
    assert not [f for f in result.owasp_findings if f.module.startswith("a02")]
    assert result.owasp_coverage["A02"] == "not_assessed"
    assert result.ssl.valid is None  # unknown, not "invalid"
    assert result.status == "partial"
