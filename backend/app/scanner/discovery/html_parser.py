"""
HTML Parser for Active Discovery.

Extracts internal links, HTML forms, input fields, script references,
and URL parameters without executing JavaScript or submitting forms.
"""

from __future__ import annotations

import re
import uuid
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from app.scanner.discovery.models import (
    DiscoveredForm,
    DiscoveredParameter,
    ParameterLocation,
)


def normalize_url(raw_url: str, base_url: str) -> str | None:
    """Resolve a relative URL against base_url and strip fragments."""
    if not raw_url:
        return None
    joined = urljoin(base_url, raw_url.strip())
    try:
        parts = urlsplit(joined)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    # Strip fragment and clean path
    path = parts.path or "/"
    # Clean redundant slashes in path
    path = re.sub(r"/{2,}", "/", path)
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def extract_url_parameters(url: str) -> list[DiscoveredParameter]:
    """Extract query parameters from a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    if not parts.query:
        return []
    params: list[DiscoveredParameter] = []
    seen = set()
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name and name not in seen:
            seen.add(name)
            params.append(
                DiscoveredParameter(
                    name=name,
                    location=ParameterLocation.QUERY,
                    param_type="text",
                    sample_value=value or None,
                )
            )
    return params


class PageHTMLParser(HTMLParser):
    """
    Extracts links, forms, inputs, and script tags from HTML.
    Handles malformed markup safely.
    """

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: set[str] = set()
        self.script_sources: set[str] = set()
        self.inline_scripts: list[str] = []
        self.forms: list[DiscoveredForm] = []

        # Parser state
        self._current_form: dict | None = None
        self._current_inputs: list[DiscoveredParameter] = []
        self._in_script: bool = False
        self._current_script_body: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_dict: dict[str, str] = {
            k.lower(): (v or "") for k, v in attrs if k is not None
        }

        # 1. Hyperlinks
        if tag_lower in ("a", "area", "link"):
            href = attr_dict.get("href")
            if href:
                normalized = normalize_url(href, self.base_url)
                if normalized:
                    self.links.add(normalized)

        # 2. Frame / iframe
        elif tag_lower in ("iframe", "frame"):
            src = attr_dict.get("src")
            if src:
                normalized = normalize_url(src, self.base_url)
                if normalized:
                    self.links.add(normalized)

        # 3. Scripts
        elif tag_lower == "script":
            src = attr_dict.get("src")
            if src:
                normalized = normalize_url(src, self.base_url)
                if normalized:
                    self.script_sources.add(normalized)
            else:
                self._in_script = True
                self._current_script_body = []

        # 4. Forms
        elif tag_lower == "form":
            action_raw = attr_dict.get("action", "")
            action = normalize_url(action_raw, self.base_url) or self.base_url
            method = attr_dict.get("method", "GET").upper()
            enctype = attr_dict.get("enctype", "application/x-www-form-urlencoded")
            self._current_form = {
                "id": str(uuid.uuid4()),
                "action": action,
                "method": method,
                "enctype": enctype,
            }
            self._current_inputs = []

        # 5. Form inputs
        elif self._current_form is not None:
            if tag_lower == "input":
                name = attr_dict.get("name")
                if name:
                    input_type = attr_dict.get("type", "text").lower()
                    value = attr_dict.get("value")
                    loc = (
                        ParameterLocation.BODY
                        if self._current_form["method"] in ("POST", "PUT", "PATCH")
                        else ParameterLocation.QUERY
                    )
                    self._current_inputs.append(
                        DiscoveredParameter(
                            name=name,
                            location=loc,
                            param_type=input_type,
                            sample_value=value or None,
                        )
                    )
            elif tag_lower == "textarea":
                name = attr_dict.get("name")
                if name:
                    loc = (
                        ParameterLocation.BODY
                        if self._current_form["method"] in ("POST", "PUT", "PATCH")
                        else ParameterLocation.QUERY
                    )
                    self._current_inputs.append(
                        DiscoveredParameter(
                            name=name,
                            location=loc,
                            param_type="textarea",
                            sample_value=None,
                        )
                    )
            elif tag_lower == "select":
                name = attr_dict.get("name")
                if name:
                    loc = (
                        ParameterLocation.BODY
                        if self._current_form["method"] in ("POST", "PUT", "PATCH")
                        else ParameterLocation.QUERY
                    )
                    self._current_inputs.append(
                        DiscoveredParameter(
                            name=name,
                            location=loc,
                            param_type="select",
                            sample_value=None,
                        )
                    )
            elif tag_lower == "button" and attr_dict.get("type", "").lower() == "submit":
                name = attr_dict.get("name")
                if name:
                    loc = (
                        ParameterLocation.BODY
                        if self._current_form["method"] in ("POST", "PUT", "PATCH")
                        else ParameterLocation.QUERY
                    )
                    self._current_inputs.append(
                        DiscoveredParameter(
                            name=name,
                            location=loc,
                            param_type="submit",
                            sample_value=attr_dict.get("value") or None,
                        )
                    )

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_script_body.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "script" and self._in_script:
            self._in_script = False
            body = "".join(self._current_script_body).strip()
            if body:
                self.inline_scripts.append(body)
            self._current_script_body = []
        elif tag_lower == "form" and self._current_form is not None:
            form = DiscoveredForm(
                id=self._current_form["id"],
                action=self._current_form["action"],
                method=self._current_form["method"],
                enctype=self._current_form["enctype"],
                inputs=self._current_inputs,
                source_url=self.base_url,
            )
            self.forms.append(form)
            # Form action is also a discovered link/route!
            self.links.add(self._current_form["action"])
            self._current_form = None
            self._current_inputs = []


def parse_html_page(
    html_content: str, base_url: str
) -> tuple[set[str], list[DiscoveredForm], set[str], list[str]]:
    """
    Parse an HTML document.
    Returns (links, forms, script_sources, inline_scripts).
    """
    parser = PageHTMLParser(base_url)
    try:
        parser.feed(html_content)
    except Exception:  # noqa: BLE001 - malformed HTML must not crash discovery
        pass
    return parser.links, parser.forms, parser.script_sources, parser.inline_scripts
