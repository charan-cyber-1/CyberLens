"""
JavaScript reference analyzer for Active Discovery.

Extracts API endpoints, routes, HTTP methods, and parameter names
from JavaScript source code and inline scripts using safe regex analysis.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from app.scanner.discovery.models import (
    DiscoveredEndpoint,
    DiscoveredParameter,
    EndpointSource,
    ParameterLocation,
)

# Regex to capture string literals that look like API routes
_API_PATH_PATTERNS = [
    # Quotes containing explicit /api/, /v1/, /graphql, /rest/ paths
    re.compile(r"""['"`](/(?:api|v\d+|graphql|rest|auth|oauth|users|admin)/[a-zA-Z0-9_\-./]*)['"`]""", re.IGNORECASE),
    # fetch('/path'...)
    re.compile(r"""fetch\s*\(\s*['"`](/[a-zA-Z0-9_\-./?&=]*)['"`]""", re.IGNORECASE),
    # axios.method('/path'...)
    re.compile(
        r"""axios\s*\.\s*(get|post|put|delete|patch)\s*\(\s*['"`](/[a-zA-Z0-9_\-./?&=]*)['"`]""",
        re.IGNORECASE,
    ),
    # $.ajax({ url: '/path' ... }) or similar objects with url/endpoint
    re.compile(
        r"""(?:url|endpoint|path|route)\s*:\s*['"`](/[a-zA-Z0-9_\-./?&=]*)['"`]""",
        re.IGNORECASE,
    ),
]

# Regex for common file extensions to ignore (images, stylesheets, fonts)
_IGNORED_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".eot"
)


def analyze_javascript_content(
    js_text: str, base_url: str
) -> list[DiscoveredEndpoint]:
    """
    Scan JavaScript content for API endpoints and parameters.
    Returns a list of DiscoveredEndpoint objects.
    """
    if not js_text:
        return []

    discovered: dict[tuple[str, str], DiscoveredEndpoint] = {}

    # 1. Check axios.method('/path')
    for match in re.finditer(
        r"""axios\s*\.\s*(get|post|put|delete|patch)\s*\(\s*['"`](/[a-zA-Z0-9_\-./?&=]*)['"`]""",
        js_text,
        re.IGNORECASE,
    ):
        method = match.group(1).upper()
        raw_path = match.group(2)
        _process_candidate(raw_path, method, base_url, discovered)

    # 2. Check other API route patterns
    for pattern in _API_PATH_PATTERNS:
        for match in pattern.finditer(js_text):
            groups = match.groups()
            raw_path = groups[-1]
            _process_candidate(raw_path, "GET", base_url, discovered)

    return list(discovered.values())


def _process_candidate(
    raw_path: str,
    method: str,
    base_url: str,
    results: dict[tuple[str, str], DiscoveredEndpoint],
) -> None:
    if not raw_path or not raw_path.startswith("/"):
        return
    # Ignore static assets
    clean_path_for_check = raw_path.split("?", 1)[0].lower()
    if clean_path_for_check.endswith(_IGNORED_EXTENSIONS):
        return

    full_url = urljoin(base_url, raw_path)
    try:
        parts = urlsplit(full_url)
    except ValueError:
        return

    path = parts.path or "/"
    # Clean redundant slashes
    path = re.sub(r"/{2,}", "/", path)
    norm_url = urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))

    params: list[DiscoveredParameter] = []
    if parts.query:
        for name, value in parse_qsl(parts.query, keep_blank_values=True):
            if name:
                params.append(
                    DiscoveredParameter(
                        name=name,
                        location=ParameterLocation.QUERY,
                        param_type="text",
                        sample_value=value or None,
                    )
                )

    # If a specific method (POST, PUT, DELETE, etc.) is already recorded, don't overwrite with GET
    if method == "GET":
        existing_keys = [k for k in results if k[0] == path and k[1] != "GET"]
        if existing_keys:
            existing = results[existing_keys[0]]
            existing_names = {p.name for p in existing.parameters}
            for p in params:
                if p.name not in existing_names:
                    existing.parameters.append(p)
                    existing_names.add(p.name)
            return

    # If this is a specific method and a generic GET was previously recorded, upgrade it
    if method != "GET" and (path, "GET") in results:
        old_get = results.pop((path, "GET"))
        existing_names = {p.name for p in params}
        for p in old_get.parameters:
            if p.name not in existing_names:
                params.append(p)
                existing_names.add(p.name)

    key = (path, method)
    if key in results:
        # Merge parameters
        existing = results[key]
        existing_names = {p.name for p in existing.parameters}
        for p in params:
            if p.name not in existing_names:
                existing.parameters.append(p)
                existing_names.add(p.name)
    else:
        results[key] = DiscoveredEndpoint(

            id=str(uuid.uuid4()),
            url=norm_url,
            path=path,
            method=method,
            parameters=params,
            content_type="application/json" if "/api/" in path else None,
            source=EndpointSource.JAVASCRIPT,
            status_code=None,
            depth=1,
        )
