import asyncio

import dns.resolver
import pytest

from app.scanner.modules import dns_analyzer


class _FakeRdata:
    def __init__(self, text):
        self._text = text

    def __str__(self):
        return self._text


class _FakeAnswer(list):
    """dnspython Answer objects are iterable over rdata; a list is enough."""


@pytest.mark.asyncio
async def test_successful_a_lookup(mocker):
    fake_answer = _FakeAnswer([_FakeRdata("93.184.216.34")])
    mock_resolve = mocker.patch(
        "dns.asyncresolver.Resolver.resolve",
        return_value=fake_answer,
        new_callable=mocker.AsyncMock,
    )
    info = await dns_analyzer.analyze_dns("example.com")
    assert info.a == ["93.184.216.34"]
    assert "A" not in info.lookup_errors
    assert mock_resolve.await_count == len(dns_analyzer._RECORD_TYPES)


@pytest.mark.asyncio
async def test_missing_record_type_no_answer(mocker):
    async def fake_resolve(hostname, record_type):
        if record_type == "MX":
            raise dns.resolver.NoAnswer()
        return _FakeAnswer([])

    mocker.patch("dns.asyncresolver.Resolver.resolve", side_effect=fake_resolve)
    info = await dns_analyzer.analyze_dns("example.com")
    assert info.mx == []
    assert "MX" not in info.lookup_errors  # NoAnswer is not an error condition


@pytest.mark.asyncio
async def test_lookup_failure_nxdomain(mocker):
    async def fake_resolve(hostname, record_type):
        raise dns.resolver.NXDOMAIN()

    mocker.patch("dns.asyncresolver.Resolver.resolve", side_effect=fake_resolve)
    info = await dns_analyzer.analyze_dns("does-not-exist.invalid")
    for record_type in dns_analyzer._RECORD_TYPES:
        assert record_type in info.lookup_errors
        assert "NXDOMAIN" in info.lookup_errors[record_type]


@pytest.mark.asyncio
async def test_lookup_timeout_recorded_as_error(mocker):
    mocker.patch.object(dns_analyzer, "_LOOKUP_TIMEOUT_SECONDS", 0.01)

    async def slow_resolve(hostname, record_type):
        await asyncio.sleep(1)

    mocker.patch("dns.asyncresolver.Resolver.resolve", side_effect=slow_resolve)
    info = await dns_analyzer.analyze_dns("example.com")
    assert "A" in info.lookup_errors
    assert "timed out" in info.lookup_errors["A"].lower()
