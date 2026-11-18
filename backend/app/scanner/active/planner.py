"""
Test planner: turns a requested category list into a concrete set of
checks to run. Categories with no registered checks are reported as
skipped rather than silently ignored, so the API response is honest
about what was and wasn't actually tested.
"""

from __future__ import annotations

from app.scanner.active.checks.base import ActiveCheck
from app.scanner.active.checks.registry import get_checks_for_category

# Categories the SRS explicitly says can't be reliably proven via
# external active HTTP requests alone (they need architectural review
# or internal logging evidence). Requesting these always returns
# not_testable rather than a fabricated pass/fail.
_NOT_TESTABLE_CATEGORIES = {
    "A02": "Cryptographic failures require inspecting key management/storage internals, not observable via active HTTP probing.",
    "A04": "Insecure design requires architectural review, not something an external probe can confirm.",
    "A08": "Software/data integrity failures require build-pipeline and artifact-signing evidence not observable externally.",
    "A09": "Logging/monitoring failures require internal log evidence this scanner has no access to.",
}


def plan_checks(categories: list[str]) -> tuple[list[ActiveCheck], list[str], dict[str, str]]:
    """Returns (selected_checks, skipped_categories, not_testable_categories)."""
    selected: list[ActiveCheck] = []
    skipped: list[str] = []
    not_testable: dict[str, str] = {}

    for category in categories:
        if category in _NOT_TESTABLE_CATEGORIES:
            not_testable[category] = _NOT_TESTABLE_CATEGORIES[category]
            continue

        checks = get_checks_for_category(category)
        if not checks:
            skipped.append(category)
            continue
        selected.extend(checks)

    return selected, skipped, not_testable
