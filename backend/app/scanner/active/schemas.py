"""API-facing request schema for POST /api/active-scan."""

from __future__ import annotations

from typing import Literal, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, HttpUrl, field_validator

from app.scanner.discovery.models import DiscoveryConfig

_KNOWN_CATEGORIES = {f"A{i:02d}" for i in range(1, 11)}


class LimitsSpec(BaseModel):
    max_requests: int = Field(default=20, ge=1, le=200)
    timeout_seconds: float = Field(default=10.0, gt=0, le=30)
    rate_limit: float = Field(default=2.0, gt=0, le=20)  # requests per second


class ActiveScanRequest(BaseModel):
    # The exact target to test — no symbolic-name indirection. Still has
    # to clear app.scanner.active.authorization before anything runs.
    target: HttpUrl
    mode: Literal["active"] = "active"
    categories: list[str] = Field(
        default_factory=lambda: ["A01", "A03", "A05", "A06", "A07", "A10"],
        max_length=10,
    )
    limits: LimitsSpec = Field(default_factory=LimitsSpec)
    discovery_enabled: bool = False
    discovery_config: Optional[DiscoveryConfig] = None
    # Optional per-request test control (check_ids). enabled_tests, when
    # given, is an allowlist; disabled_tests always wins over it.
    enabled_tests: Optional[list[str]] = Field(default=None, max_length=50)
    disabled_tests: list[str] = Field(default_factory=list, max_length=50)


    @field_validator("target")
    @classmethod
    def _validate_target(cls, target: HttpUrl) -> HttpUrl:
        raw = str(target)
        if len(raw) > 2048:
            raise ValueError("Target URL exceeds maximum length of 2048 characters.")
        parsed = urlsplit(raw)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Target URLs must not contain embedded credentials.")
        return target

    @field_validator("categories")
    @classmethod
    def _validate_categories(cls, categories: list[str]) -> list[str]:
        upper = [c.upper() for c in categories]
        unknown = set(upper) - _KNOWN_CATEGORIES
        if unknown:
            raise ValueError(f"Unknown OWASP categor(y/ies): {sorted(unknown)}")
        return upper
