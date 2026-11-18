import pytest

from app.scanner.active.authorization import TargetNotAuthorizedError, check_target_authorized


@pytest.mark.parametrize("target", [
    "http://127.0.0.1/", "http://10.0.0.1/", "http://172.16.0.1/",
    "http://192.168.1.1/", "http://169.254.1.1/", "http://100.64.0.1/",
    "http://0.0.0.0/", "http://224.0.0.1/", "http://192.0.2.1/",
    "http://[::1]/", "http://[fc00::1]/", "http://[fe80::1]/",
])
def test_non_public_ip_targets_are_always_rejected(target, monkeypatch):
    from app.scanner.active import authorization
    monkeypatch.setattr(authorization.settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "127.0.0.1,10.0.0.1,172.16.0.1,192.168.1.1,169.254.1.1,100.64.0.1,0.0.0.0,224.0.0.1,192.0.2.1,::1,fc00::1,fe80::1")
    with pytest.raises(TargetNotAuthorizedError):
        check_target_authorized(target)


def test_public_hostname_requires_exact_operator_allowlist(monkeypatch):
    from app.scanner.active import authorization
    monkeypatch.setattr(authorization.settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "staging.example.com")
    assert check_target_authorized("https://staging.example.com/") == "staging.example.com"
    with pytest.raises(TargetNotAuthorizedError):
        check_target_authorized("https://other.example.com/")
    with pytest.raises(TargetNotAuthorizedError):
        check_target_authorized("https://sub.staging.example.com/")


@pytest.mark.parametrize("target", ["ftp://example.com/", "https://user:pass@example.com/", "https:///missing-host"])
def test_malformed_or_unsupported_targets_rejected(target):
    with pytest.raises(TargetNotAuthorizedError):
        check_target_authorized(target)
