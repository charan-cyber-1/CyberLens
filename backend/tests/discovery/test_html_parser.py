"""Tests for HTML parsing, link discovery, and form extraction."""

import pytest

from app.scanner.discovery.html_parser import (
    extract_url_parameters,
    normalize_url,
    parse_html_page,
)
from app.scanner.discovery.models import ParameterLocation


def test_normalize_url():
    base = "https://example.com/sub/page"
    assert normalize_url("/login", base) == "https://example.com/login"
    assert normalize_url("details?id=123#section", base) == "https://example.com/sub/details?id=123"
    assert normalize_url("../api//v1/data", base) == "https://example.com/api/v1/data"
    assert normalize_url("javascript:alert(1)", base) is None
    assert normalize_url("mailto:info@example.com", base) is None
    assert normalize_url("", base) is None


def test_extract_url_parameters():
    url = "https://example.com/search?q=cyberlens&category=security&page=2&empty="
    params = extract_url_parameters(url)
    assert len(params) == 4
    names = {p.name for p in params}
    assert names == {"q", "category", "page", "empty"}
    q_param = next(p for p in params if p.name == "q")
    assert q_param.sample_value == "cyberlens"
    assert q_param.location == ParameterLocation.QUERY


def test_html_parsing_extracts_links_forms_inputs_scripts():
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <link rel="stylesheet" href="/static/style.css">
        <script src="/static/app.js"></script>
        <script>
            console.log("inline script");
            const apiUrl = "/api/v2/items";
        </script>
    </head>
    <body>
        <nav>
            <a href="/about">About Us</a>
            <a href="/products?category=tools">Products</a>
            <a href="https://other-domain.com/partner">External Link</a>
        </nav>
        <main>
            <form action="/login" method="POST" enctype="multipart/form-data">
                <input type="text" name="username" value="admin">
                <input type="password" name="password">
                <input type="hidden" name="csrf_token" value="xyz123">
                <button type="submit" name="submit_btn" value="login_now">Sign In</button>
            </form>

            <form action="/search" method="GET">
                <input type="text" name="search_term" value="audit">
                <select name="sort">
                    <option value="relevance">Relevance</option>
                    <option value="date">Date</option>
                </select>
                <textarea name="notes"></textarea>
            </form>
        </main>
        <footer>
            <iframe src="/embedded/frame"></iframe>
        </footer>
    </body>
    </html>
    """
    base_url = "https://example.com/home"
    links, forms, script_sources, inline_scripts = parse_html_page(html, base_url)

    # 1. Links extraction
    assert "https://example.com/about" in links
    assert "https://example.com/products?category=tools" in links
    assert "https://example.com/embedded/frame" in links
    assert "https://other-domain.com/partner" in links  # extracted from HTML, same-origin filtering is enforced in engine

    # 2. Forms extraction without submitting
    assert len(forms) == 2

    # POST Form
    post_form = next(f for f in forms if f.method == "POST")
    assert post_form.action == "https://example.com/login"
    assert post_form.enctype == "multipart/form-data"
    assert len(post_form.inputs) == 4
    input_names = {i.name: i for i in post_form.inputs}
    assert "username" in input_names
    assert input_names["username"].param_type == "text"
    assert input_names["username"].sample_value == "admin"
    assert input_names["username"].location == ParameterLocation.BODY
    assert input_names["password"].param_type == "password"
    assert input_names["csrf_token"].param_type == "hidden"
    assert input_names["submit_btn"].param_type == "submit"

    # GET Form
    get_form = next(f for f in forms if f.method == "GET")
    assert get_form.action == "https://example.com/search"
    assert len(get_form.inputs) == 3
    get_inputs = {i.name: i for i in get_form.inputs}
    assert get_inputs["search_term"].location == ParameterLocation.QUERY
    assert get_inputs["sort"].param_type == "select"
    assert get_inputs["notes"].param_type == "textarea"

    # 3. Scripts extraction
    assert "https://example.com/static/app.js" in script_sources
    assert len(inline_scripts) == 1
    assert "const apiUrl = \"/api/v2/items\";" in inline_scripts[0]


def test_malformed_html_does_not_crash_parser():
    malformed = "<html><body><form action='//bad-url' unclosed input<input name='broken'>>>"
    links, forms, script_sources, inline_scripts = parse_html_page(malformed, "https://example.com")
    assert isinstance(links, set)
    assert isinstance(forms, list)
