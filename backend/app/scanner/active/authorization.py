"""Fail-closed authorization for active scanner targets."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from app.core.config import settings


class TargetNotAuthorizedError(Exception):
    def __init__(self, reason: str, code: str = "TARGET_NOT_AUTHORIZED"):
        super().__init__(reason)
        self.reason = reason
        self.code = code


def _explicit_allowlist() -> set[str]:
    raw = settings.ACTIVE_SCAN_AUTHORIZED_HOSTS or ""
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def _is_public_ip(hostname: str) -> bool:
    try:
        return ipaddress.ip_address(hostname).is_global
    except ValueError:
        return False


def check_target_authorized(url: str) -> str:
    """Authorize only explicitly allowlisted public hostnames/IP literals."""
    try:
        parsed = urlparse(url)
        # Accessing .port validates malformed port syntax.
        _ = parsed.port
    except ValueError as exc:
        raise TargetNotAuthorizedError("Target URL is malformed.") from exc

    if parsed.scheme not in ("http", "https"):
        raise TargetNotAuthorizedError(f"Unsupported scheme '{parsed.scheme}'.")
    if parsed.username is not None or parsed.password is not None:
        raise TargetNotAuthorizedError("Credentials are not allowed in the target URL.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise TargetNotAuthorizedError("Target URL has no resolvable hostname.")

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and (not address.is_global or address.is_multicast):
        raise TargetNotAuthorizedError(
            "Loopback, private, link-local, reserved, and non-public IP targets are prohibited."
        )

    if hostname not in _explicit_allowlist():
        raise TargetNotAuthorizedError(
            f"'{hostname}' is outside the operator-configured active scan scope."
        )
    return hostname


# Categories that need an additional operator authorization beyond target scope.
SENSITIVE_CATEGORIES = frozenset({"A07", "A10"})


def _csv_set(raw: str | None) -> set[str]:
    return {h.strip().lower().rstrip(".") for h in (raw or "").split(",") if h.strip()}


def is_sensitive_scope_authorized(hostname: str) -> bool:
    return hostname.lower().rstrip(".") in _csv_set(settings.ACTIVE_SCAN_SENSITIVE_HOSTS)


def globally_disabled_tests() -> set[str]:
    return _csv_set(settings.ACTIVE_SCAN_DISABLED_TESTS)
