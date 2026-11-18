"""
Active Discovery Engine.

Discovers internal website links, routes, HTML forms, input fields,
URL parameters, and API endpoints using a safe, same-origin crawler,
robots.txt, sitemap.xml, and accessible JavaScript analysis.

Enforces authorized host verification, public-IP SSRF validation,
and never submits forms or executes destructive actions.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from app.scanner.active.authorization import TargetNotAuthorizedError, check_target_authorized
from app.scanner.discovery.html_parser import extract_url_parameters, normalize_url, parse_html_page
from app.scanner.discovery.js_analyzer import analyze_javascript_content
from app.scanner.discovery.models import (
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredParameter,
    DiscoveryConfig,
    DiscoveryResult,
    EndpointSource,
    ParameterLocation,
)
from app.scanner.discovery.robots_sitemap import parse_robots_txt, parse_sitemap_xml
from app.scanner.exceptions import InvalidTargetError
from app.scanner.models import ModuleError
from app.scanner.safe_http import PinnedHTTPClient, UnsafeTargetError, resolve_public_ips
from app.scanner.validators.url_validator import validate_target


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    default_port = 443 if parsed.scheme == "https" else 80
    return (
        parsed.scheme.lower(),
        (parsed.hostname or "").lower().rstrip("."),
        parsed.port or default_port,
    )


class ActiveDiscoveryEngine:
    """
    Crawls authorized public web targets to discover internal attack surfaces
    without submitting forms or performing destructive operations.
    """

    def __init__(self, config: DiscoveryConfig | None = None) -> None:
        self.config = config or DiscoveryConfig()

    async def discover(
        self,
        target_url: str,
        pinned_ips: list[str] | None = None,
        client: PinnedHTTPClient | None = None,
    ) -> DiscoveryResult:
        """
        Execute active discovery against target_url.
        """
        started_at = datetime.now(timezone.utc)
        target = str(target_url)

        # 1. Validation & Scope Authorization
        validated = validate_target(target)
        hostname = check_target_authorized(target)

        # 2. SSRF Protection: Resolve public IP
        if not pinned_ips:
            try:
                pinned_ips = await resolve_public_ips(hostname)
            except UnsafeTargetError as exc:
                raise TargetNotAuthorizedError(str(exc), code="UNSAFE_TARGET_ADDRESS") from exc

        target_origin = _origin(target)
        target_origin_url = f"{target_origin[0]}://{target_origin[1]}"
        if (target_origin[0] == "https" and target_origin[2] != 443) or (
            target_origin[0] == "http" and target_origin[2] != 80
        ):
            target_origin_url += f":{target_origin[2]}"

        endpoints_by_key: dict[tuple[str, str], DiscoveredEndpoint] = {}
        forms: list[DiscoveredForm] = []
        module_errors: list[ModuleError] = []
        limitations: list[str] = []

        visited_urls: set[str] = set()
        crawled_js_urls: set[str] = set()
        queue: deque[tuple[str, int]] = deque()  # (url, depth)

        # Rate limiting delay in seconds between requests
        delay = 1.0 / self.config.rate_limit if self.config.rate_limit > 0 else 0.0
        requests_made = 0
        pages_crawled = 0
        max_depth_reached = 0

        # Helper to record or update an endpoint
        def record_endpoint(
            url: str,
            method: str = "GET",
            source: EndpointSource = EndpointSource.CRAWLER,
            status_code: int | None = None,
            content_type: str | None = None,
            depth: int = 0,
            params: list[DiscoveredParameter] | None = None,
        ) -> None:
            nonlocal max_depth_reached
            try:
                parts = urlsplit(url)
            except ValueError:
                return

            if _origin(url) != target_origin:
                return

            path = parts.path or "/"
            norm_url = urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))
            key = (path, method.upper())

            all_params: list[DiscoveredParameter] = []
            if params:
                all_params.extend(params)
            # Also extract parameters from query string
            all_params.extend(extract_url_parameters(url))

            if depth > max_depth_reached:
                max_depth_reached = depth

            if key in endpoints_by_key:
                existing = endpoints_by_key[key]
                if status_code is not None:
                    existing.status_code = status_code
                if content_type is not None:
                    existing.content_type = content_type
                # Merge parameters
                existing_names = {(p.name, p.location) for p in existing.parameters}
                for p in all_params:
                    if (p.name, p.location) not in existing_names:
                        existing.parameters.append(p)
                        existing_names.add((p.name, p.location))
            else:
                deduped_params: list[DiscoveredParameter] = []
                seen_param_keys = set()
                for p in all_params:
                    pkey = (p.name, p.location)
                    if pkey not in seen_param_keys:
                        seen_param_keys.add(pkey)
                        deduped_params.append(p)

                endpoints_by_key[key] = DiscoveredEndpoint(
                    id=str(uuid.uuid4()),
                    url=norm_url,
                    path=path,
                    method=method.upper(),
                    parameters=deduped_params,
                    content_type=content_type,
                    source=source,
                    status_code=status_code,
                    depth=depth,
                )

        # Context manager for client
        async def run_discovery_with_client(http_client: PinnedHTTPClient) -> None:
            nonlocal requests_made, pages_crawled

            async def safe_get(req_url: str) -> httpx.Response | None:
                nonlocal requests_made
                if requests_made >= self.config.max_requests:
                    return None
                if delay > 0 and requests_made > 0:
                    await asyncio.sleep(delay)
                requests_made += 1
                try:
                    return await http_client.get(req_url, timeout=self.config.timeout_seconds)
                except httpx.TimeoutException:
                    module_errors.append(
                        ModuleError(module="crawler", message=f"Request to {req_url} timed out.")
                    )
                    return None
                except Exception as exc:  # noqa: BLE001
                    module_errors.append(
                        ModuleError(module="crawler", message=f"Request to {req_url} failed: {exc}")
                    )
                    return None

            # 3. Step A: robots.txt Discovery
            sitemaps_to_fetch: list[str] = []
            if self.config.check_robots and requests_made < self.config.max_requests:
                robots_url = urljoin(target_origin_url, "/robots.txt")
                resp = await safe_get(robots_url)
                if resp is not None and resp.status_code == 200:
                    record_endpoint(
                        robots_url,
                        method="GET",
                        source=EndpointSource.ROBOTS_TXT,
                        status_code=200,
                        content_type=resp.headers.get("content-type"),
                        depth=0,
                    )
                    robots_endpoints, declared_sitemaps = parse_robots_txt(resp.text, target_origin_url)
                    for ep in robots_endpoints:
                        record_endpoint(
                            ep.url,
                            method=ep.method,
                            source=EndpointSource.ROBOTS_TXT,
                            depth=0,
                        )
                        # Add interesting discovered paths to crawl queue if within max_depth
                        if ep.path not in ("/", "") and self.config.max_depth >= 1:
                            queue.append((ep.url, 1))
                    sitemaps_to_fetch.extend(declared_sitemaps)

            # 4. Step B: sitemap.xml Discovery
            if self.config.check_sitemap and requests_made < self.config.max_requests:
                default_sitemap = urljoin(target_origin_url, "/sitemap.xml")
                if default_sitemap not in sitemaps_to_fetch:
                    sitemaps_to_fetch.append(default_sitemap)

                fetched_sitemaps: set[str] = set()
                while sitemaps_to_fetch and requests_made < self.config.max_requests:
                    sitemap_url = sitemaps_to_fetch.pop(0)
                    if sitemap_url in fetched_sitemaps:
                        continue
                    fetched_sitemaps.add(sitemap_url)

                    resp = await safe_get(sitemap_url)
                    if resp is not None and resp.status_code == 200:
                        record_endpoint(
                            sitemap_url,
                            method="GET",
                            source=EndpointSource.SITEMAP,
                            status_code=200,
                            content_type=resp.headers.get("content-type"),
                            depth=0,
                        )
                        sitemap_endpoints, nested = parse_sitemap_xml(resp.text, target_origin_url)
                        for ep in sitemap_endpoints:
                            record_endpoint(
                                ep.url,
                                method=ep.method,
                                source=EndpointSource.SITEMAP,
                                depth=0,
                                params=ep.parameters,
                            )
                            # Seed queue with discovered same-origin pages
                            if ep.url not in visited_urls and len(queue) < self.config.max_pages:
                                queue.append((ep.url, 1))
                        for n in nested:
                            if n not in fetched_sitemaps and len(sitemaps_to_fetch) < 5:
                                sitemaps_to_fetch.append(n)

            # 5. Step C: Crawl Target Root and Discovered Pages (BFS)
            # Seed root target
            normalized_target = normalize_url(target, target_origin_url) or target
            queue.appendleft((normalized_target, 0))

            while (
                queue
                and requests_made < self.config.max_requests
                and pages_crawled < self.config.max_pages
            ):
                current_url, current_depth = queue.popleft()

                # Clean and normalize current_url
                parts = urlsplit(current_url)
                norm_current = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
                if norm_current in visited_urls:
                    continue
                if _origin(norm_current) != target_origin:
                    continue

                visited_urls.add(norm_current)
                pages_crawled += 1

                resp = await safe_get(norm_current)
                if resp is None:
                    continue

                content_type = resp.headers.get("content-type", "").lower()
                record_endpoint(
                    norm_current,
                    method="GET",
                    source=EndpointSource.CRAWLER,
                    status_code=resp.status_code,
                    content_type=content_type,
                    depth=current_depth,
                )

                # Process HTML pages
                if "text/html" in content_type:
                    links, page_forms, script_srcs, inline_scripts = parse_html_page(
                        resp.text, norm_current
                    )

                    # A. Record and queue links
                    for link in links:
                        if _origin(link) == target_origin:
                            record_endpoint(link, method="GET", source=EndpointSource.CRAWLER, depth=current_depth + 1)
                            if (
                                current_depth + 1 <= self.config.max_depth
                                and link not in visited_urls
                                and len(visited_urls) + len(queue) < self.config.max_pages * 2
                            ):
                                queue.append((link, current_depth + 1))

                    # B. Record Forms (without submitting!)
                    if self.config.extract_forms:
                        for form in page_forms:
                            forms.append(form)
                            record_endpoint(
                                form.action,
                                method=form.method,
                                source=EndpointSource.FORM,
                                content_type=form.enctype,
                                depth=current_depth,
                                params=form.inputs,
                            )

                    # C. Process Inline Scripts
                    if self.config.parse_javascript:
                        for script_text in inline_scripts:
                            js_endpoints = analyze_javascript_content(script_text, norm_current)
                            for ep in js_endpoints:
                                record_endpoint(
                                    ep.url,
                                    method=ep.method,
                                    source=EndpointSource.JAVASCRIPT,
                                    content_type=ep.content_type,
                                    depth=current_depth,
                                    params=ep.parameters,
                                )

                    # D. Fetch and Process Accessible same-origin JavaScript files
                    if self.config.parse_javascript:
                        for script_src in script_srcs:
                            if (
                                _origin(script_src) == target_origin
                                and script_src not in crawled_js_urls
                                and requests_made < self.config.max_requests
                            ):
                                crawled_js_urls.add(script_src)
                                js_resp = await safe_get(script_src)
                                if js_resp is not None and js_resp.status_code == 200:
                                    record_endpoint(
                                        script_src,
                                        method="GET",
                                        source=EndpointSource.CRAWLER,
                                        status_code=200,
                                        content_type=js_resp.headers.get("content-type"),
                                        depth=current_depth + 1,
                                    )
                                    js_endpoints = analyze_javascript_content(js_resp.text, script_src)
                                    for ep in js_endpoints:
                                        record_endpoint(
                                            ep.url,
                                            method=ep.method,
                                            source=EndpointSource.JAVASCRIPT,
                                            content_type=ep.content_type,
                                            depth=current_depth + 1,
                                            params=ep.parameters,
                                        )

                # Process standalone JSON or JS pages
                elif "application/javascript" in content_type or norm_current.endswith(".js"):
                    if self.config.parse_javascript:
                        js_endpoints = analyze_javascript_content(resp.text, norm_current)
                        for ep in js_endpoints:
                            record_endpoint(
                                ep.url,
                                method=ep.method,
                                source=EndpointSource.JAVASCRIPT,
                                content_type=ep.content_type,
                                depth=current_depth,
                                params=ep.parameters,
                            )
                elif "application/json" in content_type:
                    record_endpoint(
                        norm_current,
                        method="GET",
                        source=EndpointSource.CRAWLER,
                        status_code=resp.status_code,
                        content_type="application/json",
                        depth=current_depth,
                    )

        if client is not None:
            await run_discovery_with_client(client)
        else:
            async with PinnedHTTPClient(target, pinned_ips) as new_client:
                await run_discovery_with_client(new_client)

        completed_at = datetime.now(timezone.utc)
        duration_ms = (completed_at - started_at).total_seconds() * 1000

        # Assess completion status
        if requests_made >= self.config.max_requests:
            limitations.append(
                f"The maximum request budget of {self.config.max_requests} was reached; some routes may remain undiscovered."
            )
        if pages_crawled >= self.config.max_pages:
            limitations.append(
                f"The page limit of {self.config.max_pages} pages was reached."
            )
        limitations.append("Active discovery only maps accessible internal routes and forms; forms are never submitted.")

        status = "completed"
        if module_errors and not endpoints_by_key:
            status = "failed"
        elif module_errors:
            status = "partial"

        endpoints_list = sorted(endpoints_by_key.values(), key=lambda e: (e.path, e.method))

        return DiscoveryResult(
            status=status,
            target=target,
            hostname=hostname,
            endpoints=endpoints_list,
            forms=forms,
            total_discovered=len(endpoints_list),
            pages_crawled=pages_crawled,
            requests_made=requests_made,
            crawl_depth_reached=max_depth_reached,
            module_errors=module_errors,
            limitations=limitations,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=round(duration_ms, 2),
        )
