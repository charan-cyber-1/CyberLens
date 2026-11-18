from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.scanner.exceptions import ModuleExecutionError
from app.scanner.modules import whois_analyzer


@pytest.mark.asyncio
async def test_successful_whois_lookup(mocker):
    record = SimpleNamespace(
        registrar="Example Registrar LLC",
        creation_date=datetime(2010, 1, 1, tzinfo=timezone.utc),
        expiration_date=datetime(2030, 1, 1, tzinfo=timezone.utc),
        name_servers=["ns1.example.com", "NS2.example.com"],
        status=["clientTransferProhibited"],
        text="Registrar: Example Registrar LLC",
    )
    mocker.patch("whois.whois", return_value=record)

    info = await whois_analyzer.analyze_whois("example.com")
    assert info.available is True
    assert info.registrar == "Example Registrar LLC"
    assert info.nameservers == ["ns1.example.com", "ns2.example.com"]
    assert info.domain_age_days is not None and info.domain_age_days > 0


@pytest.mark.asyncio
async def test_missing_fields_handled(mocker):
    record = SimpleNamespace(
        registrar=None,
        creation_date=None,
        expiration_date=None,
        name_servers=None,
        status=None,
        text=None,
    )
    mocker.patch("whois.whois", return_value=record)

    info = await whois_analyzer.analyze_whois("example.com")
    assert info.available is False
    assert info.domain_age_days is None
    assert info.nameservers == []


@pytest.mark.asyncio
async def test_privacy_protected_detected(mocker):
    record = SimpleNamespace(
        registrar="WhoisGuard Protected",
        creation_date=None,
        expiration_date=None,
        name_servers=[],
        status=[],
        text="",
    )
    mocker.patch("whois.whois", return_value=record)

    info = await whois_analyzer.analyze_whois("example.com")
    assert info.privacy_protected is True


@pytest.mark.asyncio
async def test_lookup_failure_raises_module_execution_error(mocker):
    mocker.patch("whois.whois", side_effect=ConnectionError("WHOIS server unreachable"))

    with pytest.raises(ModuleExecutionError):
        await whois_analyzer.analyze_whois("example.com")


@pytest.mark.asyncio
async def test_none_record_returns_unavailable(mocker):
    mocker.patch("whois.whois", return_value=None)
    info = await whois_analyzer.analyze_whois("example.com")
    assert info.available is False
