"""
Parsers for robots.txt and sitemap.xml in Active Discovery.

Discovers internal routes and endpoints declared in robots.txt and sitemaps,
enforcing strict same-origin filtering.
"""

from __future__ import annotations

import re
import uuid
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from app.scanner.discovery.models import (
    DiscoveredEndpoint,
    DiscoveredParameter,
    EndpointSource,
    ParameterLocation,
)


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    default_port = 443 if parsed.scheme == "https" else 80
    return (
        parsed.scheme.lower(),
        (parsed.hostname or "").lower().rstrip("."),
        parsed.port or default_port,
    )


def parse_robots_txt(
    content: str, base_url: str
) -> tuple[list[DiscoveredEndpoint], list[str]]:
    """
    Parse robots.txt content.
    Returns (discovered_endpoints, sitemap_urls).
    """
    endpoints: list[DiscoveredEndpoint] = []
    sitemaps: list[str] = []
    seen_paths: set[str] = set()

    target_origin = _origin(base_url)

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if ":" not in line:
            continue

        directive, _, val = line.partition(":")
        directive = directive.strip().lower()
        val = val.strip()
        if not val:
            continue

        if directive in ("disallow", "allow"):
            # Robots paths often start with /
            raw_path = val.split("$")[0].strip()  # strip regex end-of-string if present
            if not raw_path.startswith("/"):
                raw_path = "/" + raw_path
            # Strip wildcard characters for base endpoint record
            clean_path = raw_path.replace("*", "")
            if not clean_path:
                clean_path = "/"

            if clean_path not in seen_paths:
                seen_paths.add(clean_path)
                full_url = urljoin(base_url, clean_path)
                try:
                    parts = urlsplit(full_url)
                    if _origin(full_url) == target_origin:
                        endpoints.append(
                            DiscoveredEndpoint(
                                id=str(uuid.uuid4()),
                                url=urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, "")),
                                path=parts.path or "/",
                                method="GET",
                                parameters=[],
                                content_type=None,
                                source=EndpointSource.ROBOTS_TXT,
                                status_code=None,
                                depth=0,
                            )
                        )
                except ValueError:
                    continue

        elif directive == "sitemap":
            sitemap_url = val
            if sitemap_url.startswith("/"):
                sitemap_url = urljoin(base_url, sitemap_url)
            try:
                if _origin(sitemap_url) == target_origin:
                    sitemaps.append(sitemap_url)
            except ValueError:
                continue

    return endpoints, sitemaps


def parse_sitemap_xml(
    xml_content: str, base_url: str
) -> tuple[list[DiscoveredEndpoint], list[str]]:
    """
    Safely parse sitemap.xml content.
    Returns (discovered_endpoints, nested_sitemap_urls).
    Enforces strict same-origin restrictions on all discovered URLs.
    """
    endpoints: list[DiscoveredEndpoint] = []
    nested_sitemaps: list[str] = []
    seen_urls: set[str] = set()

    target_origin = _origin(base_url)

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError:
        return [], []

    # Strip XML namespace if present, e.g. {http://www.sitemaps.org/schemas/sitemap/0.9}
    for elem in root.iter():
        tag = elem.tag
        if "}" in tag:
            tag = tag.split("}", 1)[1]
        tag_lower = tag.lower()

        if tag_lower == "loc" and elem.text:
            loc = elem.text.strip()
            try:
                parts = urlsplit(loc)
                if parts.scheme not in ("http", "https"):
                    continue
                if _origin(loc) != target_origin:
                    # Enforce same-origin: ignore external URLs
                    continue

                clean_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
                if clean_url in seen_urls:
                    continue
                seen_urls.add(clean_url)

                if clean_url.endswith(".xml") or "sitemap" in parts.path.lower():
                    nested_sitemaps.append(clean_url)
                else:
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

                    endpoints.append(
                        DiscoveredEndpoint(
                            id=str(uuid.uuid4()),
                            url=clean_url,
                            path=parts.path or "/",
                            method="GET",
                            parameters=params,
                            content_type=None,
                            source=EndpointSource.SITEMAP,
                            status_code=None,
                            depth=0,
                        )
                    )
            except ValueError:
                continue

    return endpoints, nested_sitemaps
