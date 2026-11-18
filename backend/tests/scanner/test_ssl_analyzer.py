import ssl
from datetime import datetime, timedelta, timezone

import pytest

from app.scanner.modules import ssl_analyzer


def _cert(days_from_now: int, protocol="TLSv1.3"):
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(days=365)
    not_after = now + timedelta(days=days_from_now)
    fmt = "%b %d %H:%M:%S %Y GMT"
    cert = {
        "issuer": ((("organizationName", "Test CA"),),),
        "subject": ((("commonName", "example.com"),),),
        "notBefore": not_before.strftime(fmt),
        "notAfter": not_after.strftime(fmt),
    }
    return cert, protocol


@pytest.mark.asyncio
async def test_http_target_not_applicable():
    info = await ssl_analyzer.analyze_ssl("example.com", 80, is_https=False)
    assert info.applicable is False
    assert info.valid is None


@pytest.mark.asyncio
async def test_valid_certificate_grades_a(mocker):
    cert, protocol = _cert(days_from_now=200)
    mocker.patch.object(ssl_analyzer, "_fetch_certificate", return_value=(cert, protocol))
    info = await ssl_analyzer.analyze_ssl("example.com", 443, is_https=True)
    assert info.applicable is True
    assert info.valid is True
    assert info.grade == "A"
    assert info.issues == []


@pytest.mark.asyncio
async def test_expiring_soon_flagged_and_graded_b(mocker):
    cert, protocol = _cert(days_from_now=10)
    mocker.patch.object(ssl_analyzer, "_fetch_certificate", return_value=(cert, protocol))
    info = await ssl_analyzer.analyze_ssl("example.com", 443, is_https=True)
    assert info.valid is True
    assert info.grade == "B"
    assert any("expires soon" in i for i in info.issues)


@pytest.mark.asyncio
async def test_expired_certificate_flagged_invalid_grade_f(mocker):
    cert, protocol = _cert(days_from_now=-5)
    mocker.patch.object(ssl_analyzer, "_fetch_certificate", return_value=(cert, protocol))
    info = await ssl_analyzer.analyze_ssl("example.com", 443, is_https=True)
    assert info.valid is False
    assert info.grade == "F"
    assert any("expired" in i.lower() for i in info.issues)


@pytest.mark.asyncio
async def test_weak_protocol_flagged(mocker):
    cert, protocol = _cert(days_from_now=200, protocol="TLSv1")
    mocker.patch.object(ssl_analyzer, "_fetch_certificate", return_value=(cert, protocol))
    info = await ssl_analyzer.analyze_ssl("example.com", 443, is_https=True)
    assert info.grade == "D"
    assert any("obsolete" in i.lower() for i in info.issues)


@pytest.mark.asyncio
async def test_hostname_mismatch_handled_gracefully(mocker):
    mocker.patch.object(
        ssl_analyzer,
        "_fetch_certificate",
        side_effect=ssl.SSLCertVerificationError("hostname 'example.com' doesn't match"),
    )
    info = await ssl_analyzer.analyze_ssl("example.com", 443, is_https=True)
    assert info.valid is False
    assert info.grade == "F"
    assert any("mismatch" in i.lower() for i in info.issues)


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ConnectionError("refused"), TimeoutError("timed out"), OSError("unreachable")])
async def test_connection_failure_is_a_module_error_not_a_fake_invalid_cert(mocker, error):
    from app.scanner.exceptions import ModuleExecutionError

    mocker.patch.object(ssl_analyzer, "_fetch_certificate", side_effect=error)
    with pytest.raises(ModuleExecutionError, match="could not be made"):
        await ssl_analyzer.analyze_ssl("example.com", 443, is_https=True)


@pytest.mark.asyncio
async def test_tls_handshake_failure_is_still_reported_as_invalid(mocker):
    # The server answered, so a failed handshake is a real observation.
    mocker.patch.object(ssl_analyzer, "_fetch_certificate", side_effect=ssl.SSLError("handshake failure"))
    info = await ssl_analyzer.analyze_ssl("example.com", 443, is_https=True)
    assert info.valid is False
    assert info.grade == "F"
