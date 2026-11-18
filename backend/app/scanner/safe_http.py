"""HTTP access constrained to public, pre-resolved target addresses."""

from __future__ import annotations

import asyncio
import ipaddress
import socket

import httpx


class UnsafeTargetError(ValueError):
    """Raised when a target resolves outside the scanner's public scope."""


async def resolve_public_ips(hostname: str) -> list[str]:
    """Resolve a host once and reject the full answer set if any IP is unsafe."""
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [str(literal)]
    except ValueError:
        loop = asyncio.get_running_loop()
        try:
            results = await loop.getaddrinfo(
                hostname, None, type=socket.SOCK_STREAM
            )
        except (OSError, socket.gaierror) as exc:
            raise UnsafeTargetError("Target hostname could not be resolved safely.") from exc
        addresses = list(dict.fromkeys(result[4][0] for result in results))

    if not addresses:
        raise UnsafeTargetError("Target hostname did not resolve to an address.")
    if any(
        not ipaddress.ip_address(address.split("%", 1)[0]).is_global
        or ipaddress.ip_address(address.split("%", 1)[0]).is_multicast
        for address in addresses
    ):
        raise UnsafeTargetError(
            "Target hostname resolves to a private, reserved, or otherwise non-public address."
        )
    return addresses


def _origin(url: httpx.URL) -> tuple[str, str, int]:
    default_port = 443 if url.scheme == "https" else 80
    return url.scheme.lower(), url.host.lower().rstrip("."), url.port or default_port


class PinnedHTTPClient:
    """HTTPX-compatible GET client that connects to vetted IP literals.

    The request URL is rewritten to a vetted address, while Host and TLS SNI
    retain the original hostname. Proxy environment variables are ignored so
    a proxy cannot perform a second, unvalidated DNS lookup.
    """

    def __init__(
        self,
        target_url: str,
        pinned_ips: list[str] | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._target = httpx.URL(target_url)
        self._pinned_ips = list(pinned_ips or [])
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    async def __aenter__(self) -> "PinnedHTTPClient":
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *args) -> None:
        await self._client.__aexit__(*args)

    async def get(self, url: str | httpx.URL, **kwargs) -> httpx.Response:
        requested = httpx.URL(url)
        if _origin(requested) != _origin(self._target):
            raise UnsafeTargetError("Request destination is outside the authorized target origin.")

        if not self._pinned_ips:
            self._pinned_ips = await resolve_public_ips(requested.host)

        ip = self._pinned_ips[0]
        try:
            parsed_ip = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise UnsafeTargetError("Pinned address is not an IP literal.") from exc
        if not parsed_ip.is_global or parsed_ip.is_multicast:
            raise UnsafeTargetError("Pinned address is not a public unicast address.")

        pinned_url = requested.copy_with(host=ip)
        host = requested.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        default_port = 443 if requested.scheme == "https" else 80
        port = requested.port or default_port
        if port != default_port:
            host = f"{host}:{port}"

        headers = httpx.Headers(kwargs.pop("headers", None))
        headers["Host"] = host
        extensions = dict(kwargs.pop("extensions", {}) or {})
        extensions["sni_hostname"] = requested.host
        # Callers cannot opt into redirect following; each hop would need a
        # fresh scope check and independently pinned address.
        kwargs.pop("follow_redirects", None)
        return await self._client.get(
            pinned_url,
            headers=headers,
            extensions=extensions,
            follow_redirects=False,
            **kwargs,
        )
