"""Tests for JavaScript reference and API endpoint analyzer."""

import pytest

from app.scanner.discovery.js_analyzer import analyze_javascript_content
from app.scanner.discovery.models import EndpointSource


def test_analyze_javascript_content():
    js_code = """
    function fetchUserProfile(userId) {
        return fetch('/api/v1/users/' + userId);
    }

    async function login(username, password) {
        return axios.post('/auth/token?grant_type=password', { username, password });
    }

    async function deleteAccount(id) {
        return axios.delete('/api/v1/users/delete?id=' + id);
    }

    const config = {
        endpoint: '/graphql',
        secondaryRoute: '/v2/reports/summary',
        ignoreThisAsset: '/static/logo.png',
        ignoreThisCss: '/static/styles.css'
    };
    """
    base_url = "https://example.com"
    endpoints = analyze_javascript_content(js_code, base_url)

    by_path = {e.path: e for e in endpoints}

    # /api/v1/users/
    assert "/api/v1/users/" in by_path
    assert by_path["/api/v1/users/"].method == "GET"
    assert by_path["/api/v1/users/"].source == EndpointSource.JAVASCRIPT

    # /auth/token (POST)
    assert "/auth/token" in by_path
    assert by_path["/auth/token"].method == "POST"
    param_names = {p.name for p in by_path["auth/token" if "auth/token" in by_path else "/auth/token"].parameters}
    assert "grant_type" in param_names

    # /api/v1/users/delete (DELETE)
    assert "/api/v1/users/delete" in by_path
    assert by_path["/api/v1/users/delete"].method == "DELETE"
    assert any(p.name == "id" for p in by_path["/api/v1/users/delete"].parameters)

    # /graphql
    assert "/graphql" in by_path

    # /v2/reports/summary
    assert "/v2/reports/summary" in by_path

    # Static assets ignored
    assert "/static/logo.png" not in by_path
    assert "/static/styles.css" not in by_path
