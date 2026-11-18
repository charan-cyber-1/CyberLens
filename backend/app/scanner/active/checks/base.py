"""Common interface every active check implements."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional, Protocol

import httpx

from app.scanner.safe_http import PinnedHTTPClient

from app.scanner.active.models import ActiveFinding
from app.scanner.active.rate_limit import RequestBudget
from app.scanner.active.schemas import LimitsSpec

if TYPE_CHECKING:
    from app.scanner.discovery.models import DiscoveredEndpoint, DiscoveredForm


class ActiveCheckError(Exception):
    """A check could not finish (timeout, connection failure).

    The engine records it as a module error. A check that never got a response
    must not look like a check that ran and found nothing.
    """


def request_error(exc: Exception) -> ActiveCheckError:
    """Turn an httpx failure into a readable ActiveCheckError."""
    detail = str(exc).strip()
    if isinstance(exc, httpx.TimeoutException):
        text = "Request timed out"
    else:
        text = f"Request failed ({type(exc).__name__})"
    return ActiveCheckError(f"{text}: {detail}" if detail else text)


@dataclass
class ActiveCheckContext:
    """Everything a check needs to run, and nothing it can use to escape its budget."""

    target_url: str
    hostname: str
    http_client: PinnedHTTPClient
    budget: RequestBudget
    limits: LimitsSpec
    discovered_endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    discovered_forms: list[DiscoveredForm] = field(default_factory=list)



class ActiveCheck(Protocol):
    category: str    # e.g. "A05"
    check_id: str    # e.g. "a05-exposed-env-file"

    async def run(self, context: ActiveCheckContext) -> Optional[ActiveFinding]:
        """Return an ActiveFinding if something was observed, else None."""
        ...
