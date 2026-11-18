"""Tests for robots.txt and sitemap.xml parsers."""

import pytest

from app.scanner.discovery.models import EndpointSource
from app.scanner.discovery.robots_sitemap import parse_robots_txt, parse_sitemap_xml


def test_parse_robots_txt():
    robots_content = """
    User-agent: *
    Disallow: /admin
    Disallow: /internal/api/*
    Disallow: /temp/
    Allow: /public/
    Allow: /api/v1/health

    # External sitemap (should be dropped)
    Sitemap: https://external.com/sitemap.xml
    # Internal sitemap (should be kept)
    Sitemap: https://example.com/sitemap.xml
    Sitemap: /sitemap-products.xml
    """
    base_url = "https://example.com"
    endpoints, sitemaps = parse_robots_txt(robots_content, base_url)

    paths = {e.path for e in endpoints}
    assert "/admin" in paths
    assert "/internal/api/" in paths
    assert "/public/" in paths
    assert "/api/v1/health" in paths

    for ep in endpoints:
        assert ep.source == EndpointSource.ROBOTS_TXT
        assert ep.method == "GET"

    assert "https://example.com/sitemap.xml" in sitemaps
    assert "https://example.com/sitemap-products.xml" in sitemaps
    assert "https://external.com/sitemap.xml" not in sitemaps


def test_parse_sitemap_xml_with_same_origin_enforcement():
    sitemap_content = """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <url>
            <loc>https://example.com/page1</loc>
        </url>
        <url>
            <loc>https://example.com/items?category=security&amp;sort=asc</loc>
        </url>
        <!-- External domain must be ignored -->
        <url>
            <loc>https://unauthorized-domain.com/secret</loc>
        </url>
    </urlset>
    """
    base_url = "https://example.com"
    endpoints, nested = parse_sitemap_xml(sitemap_content, base_url)

    urls = {e.url for e in endpoints}
    assert "https://example.com/page1" in urls
    assert "https://example.com/items?category=security&sort=asc" in urls
    assert not any("unauthorized-domain.com" in e.url for e in endpoints)

    items_ep = next(e for e in endpoints if "/items" in e.path)
    param_names = {p.name for p in items_ep.parameters}
    assert param_names == {"category", "sort"}


def test_parse_sitemap_index_with_nested_sitemaps():
    index_content = """<?xml version="1.0" encoding="UTF-8"?>
    <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <sitemap>
            <loc>https://example.com/sitemap-users.xml</loc>
        </sitemap>
        <sitemap>
            <loc>https://example.com/sitemap-posts.xml</loc>
        </sitemap>
        <!-- External sitemap index item must be ignored -->
        <sitemap>
            <loc>https://external-site.com/sitemap.xml</loc>
        </sitemap>
    </sitemapindex>
    """
    base_url = "https://example.com"
    endpoints, nested = parse_sitemap_xml(index_content, base_url)

    assert "https://example.com/sitemap-users.xml" in nested
    assert "https://example.com/sitemap-posts.xml" in nested
    assert "https://external-site.com/sitemap.xml" not in nested
