"""
Pluggable registry of active checks, keyed by OWASP category.

Category packages (checks/a05/, checks/a06/, ...) register their checks
by calling register_check() when imported. get_checks_for_category()
imports a category's package lazily, so categories with no implemented
checks yet don't need empty placeholder modules.
"""

from __future__ import annotations

from collections import defaultdict

from app.scanner.active.checks.base import ActiveCheck

_REGISTRY: dict[str, list[ActiveCheck]] = defaultdict(list)

# Only categories with at least one real check appear here. Anything
# else is legitimately "not yet implemented" rather than a stub.
_CATEGORY_MODULES = {
    "A01": "app.scanner.active.checks.a01",
    "A03": "app.scanner.active.checks.a03",
    "A05": "app.scanner.active.checks.a05",
    "A06": "app.scanner.active.checks.a06",
    "A07": "app.scanner.active.checks.a07",
    "A10": "app.scanner.active.checks.a10",
}


def register_check(check: ActiveCheck) -> ActiveCheck:
    _REGISTRY[check.category].append(check)
    return check


def get_checks_for_category(category: str) -> list[ActiveCheck]:
    module_path = _CATEGORY_MODULES.get(category)
    if module_path is not None and category not in _REGISTRY:
        import importlib

        importlib.import_module(module_path)
    return list(_REGISTRY.get(category, []))


def implemented_categories() -> set[str]:
    return set(_CATEGORY_MODULES.keys())
