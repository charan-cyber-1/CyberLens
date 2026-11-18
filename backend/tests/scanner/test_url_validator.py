import pytest

from app.scanner.exceptions import InvalidTargetError
from app.scanner.validators.url_validator import validate_target


def test_valid_https_url():
    result = validate_target("https://example.com")
    assert result.scheme == "https"
    assert result.hostname == "example.com"
    assert result.is_https is True
    assert result.port == 443


def test_valid_http_url_with_port_and_path():
    result = validate_target("http://example.com:8080/path?x=1")
    assert result.scheme == "http"
    assert result.port == 8080
    assert result.path == "/path"


def test_malformed_url_no_scheme():
    with pytest.raises(InvalidTargetError):
        validate_target("not a url")


def test_unsupported_scheme():
    with pytest.raises(InvalidTargetError):
        validate_target("ftp://example.com")


def test_empty_url():
    with pytest.raises(InvalidTargetError):
        validate_target("")


def test_missing_hostname():
    with pytest.raises(InvalidTargetError):
        validate_target("https://")


@pytest.mark.parametrize(
    "target",
    ["https://localhost", "https://127.0.0.1", "https://192.168.1.1", "https://10.0.0.5", "https://[::1]"],
)
def test_rejects_private_or_loopback_targets(target):
    with pytest.raises(InvalidTargetError):
        validate_target(target)


def test_rejects_bare_hostname_without_tld():
    with pytest.raises(InvalidTargetError):
        validate_target("https://noTLD")
