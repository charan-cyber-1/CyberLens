"""
Pydantic models for the Active Discovery Engine.

Defines schemas for discovered parameters, forms, routes, endpoints,
discovery configuration, and structured discovery results.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.scanner.models import ModuleError


class ParameterLocation(str, enum.Enum):
    QUERY = "query"
    BODY = "body"
    PATH = "path"
    HEADER = "header"


class DiscoveredParameter(BaseModel):
    """An input field or URL query parameter observed on the target."""
    name: str
    location: ParameterLocation = ParameterLocation.QUERY
    param_type: Optional[str] = "text"  # e.g. text, password, hidden, email, number
    sample_value: Optional[str] = None


class DiscoveredForm(BaseModel):
    """An HTML form extracted without submitting values."""
    id: str
    action: str  # absolute URL
    method: str = "GET"  # GET, POST, etc.
    enctype: Optional[str] = "application/x-www-form-urlencoded"
    inputs: list[DiscoveredParameter] = Field(default_factory=list)
    source_url: str


class EndpointSource(str, enum.Enum):
    CRAWLER = "crawler"
    FORM = "form"
    ROBOTS_TXT = "robots.txt"
    SITEMAP = "sitemap"
    JAVASCRIPT = "javascript"


class DiscoveredEndpoint(BaseModel):
    """An internal route or API endpoint discovered on the target."""
    id: str
    url: str  # full normalized URL
    path: str  # URL path e.g. /api/v1/users
    method: str = "GET"  # GET, POST, PUT, DELETE, PATCH, etc.
    parameters: list[DiscoveredParameter] = Field(default_factory=list)
    content_type: Optional[str] = None  # text/html, application/json, etc.
    source: EndpointSource = EndpointSource.CRAWLER
    status_code: Optional[int] = None
    depth: int = 0


class DiscoveryConfig(BaseModel):
    """Configurable limits and toggles for the active crawler."""
    max_depth: int = Field(default=3, ge=1, le=10)
    max_pages: int = Field(default=30, ge=1, le=200)
    max_requests: int = Field(default=50, ge=1, le=500)
    timeout_seconds: float = Field(default=10.0, gt=0, le=30.0)
    rate_limit: float = Field(default=5.0, gt=0, le=200.0)  # requests per second
    check_robots: bool = True
    check_sitemap: bool = True
    parse_javascript: bool = True
    extract_forms: bool = True


class DiscoveryResult(BaseModel):
    """Complete structured output from an Active Discovery scan."""
    status: Literal["completed", "partial", "failed"] = "completed"
    target: str
    hostname: str
    endpoints: list[DiscoveredEndpoint] = Field(default_factory=list)
    forms: list[DiscoveredForm] = Field(default_factory=list)
    total_discovered: int = 0
    pages_crawled: int = 0
    requests_made: int = 0
    crawl_depth_reached: int = 0
    module_errors: list[ModuleError] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime
    duration_ms: float
