import pytest

from app.scanner.exceptions import InvalidTargetError
from app.scanner.modules import website_info


async def test_resolve_ips_rejects_private_address_answers(mocker):
    from app.scanner.safe_http import UnsafeTargetError
    async def reject(_hostname):
        raise UnsafeTargetError("Target resolves to non-public address")
    mocker.patch.object(website_info, "resolve_public_ips", reject)

    with pytest.raises(InvalidTargetError, match="non-public"):
        await website_info.resolve_ips("public-looking.example")


async def test_resolve_ips_accepts_public_address_answers(mocker):
    async def accept(_hostname):
        return ["93.184.216.34"]
    mocker.patch.object(website_info, "resolve_public_ips", accept)

    assert await website_info.resolve_ips("example.com") == ["93.184.216.34"]
