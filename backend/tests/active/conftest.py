import pytest


@pytest.fixture(autouse=True)
def active_engine_isolated_from_network(monkeypatch):
    """Use an explicitly scoped public test name and prevent network access."""
    from app.core.config import settings
    from app.scanner.active import engine

    monkeypatch.setattr(settings, "ACTIVE_SCAN_AUTHORIZED_HOSTS", "staging.example.com")

    async def resolve(_hostname):
        return ["93.184.216.34"]

    class NoNetworkClient:
        def __init__(self, *_args, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def get(self, *_args, **_kwargs):
            import httpx
            raise httpx.ConnectError("network disabled in unit test")

    monkeypatch.setattr(engine, "resolve_public_ips", resolve)
    monkeypatch.setattr(engine, "PinnedHTTPClient", NoNetworkClient)
