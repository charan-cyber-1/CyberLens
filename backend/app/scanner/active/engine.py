"""
Active test engine.

    ActiveScanRequest
        -> authorization gate (authorization.check_target_authorized)
        -> RequestBudget (rate limit + request cap)
        -> planner.plan_checks
        -> execute each check in isolation (one failing check does not
           abort the scan; it's recorded in module_errors)
        -> ActiveScanResult
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.scanner.safe_http import PinnedHTTPClient, UnsafeTargetError, resolve_public_ips

from app.scanner.active.assessment import build_assessment
from app.scanner.active.authorization import (
    SENSITIVE_CATEGORIES,
    TargetNotAuthorizedError,
    check_target_authorized,
    globally_disabled_tests,
    is_sensitive_scope_authorized,
)
from app.scanner.active.checks.base import ActiveCheckContext
from app.scanner.active.models import ActiveScanResult, ModuleError, ScanStatus
from app.scanner.active.planner import plan_checks
from app.scanner.active.rate_limit import RequestBudget, RequestBudgetExceededError
from app.scanner.active.schemas import ActiveScanRequest
from app.scanner.discovery.engine import ActiveDiscoveryEngine
from app.scanner.discovery.models import DiscoveryConfig, DiscoveryResult



# A single check's own request(s) must not stall the whole scan
# indefinitely; this is on top of (not instead of) the per-request
# timeout used for the actual httpx calls.
_CHECK_WALL_CLOCK_MULTIPLIER = 4.0


def _describe(exc: BaseException) -> str:
    """Some exceptions (e.g. httpx timeouts) have an empty str()."""
    return str(exc).strip() or type(exc).__name__


class ActiveTestEngine:
    async def run(
        self,
        request: ActiveScanRequest,
        discovery_result: Optional[DiscoveryResult] = None,
    ) -> ActiveScanResult:
        started_at = datetime.now(timezone.utc)
        target_url = str(request.target)

        # 1. Authorization gate. Not caught — an unauthorized target must
        #    fail fast and loud, never degrade into a partial scan.
        hostname = check_target_authorized(target_url)
        try:
            pinned_ips = await resolve_public_ips(hostname)
        except UnsafeTargetError as exc:
            raise TargetNotAuthorizedError(str(exc), code="UNSAFE_TARGET_ADDRESS") from exc

        # 2. Shared request budget every check must go through.
        budget = RequestBudget(request.limits)

        # 3. Plan which checks to run.
        checks, skipped_categories, not_testable_categories = plan_checks(request.categories)

        # 3b. Test control + sensitive-scope gating. Checks removed here are
        #     reported (disabled_tests / scope_required_categories), never run.
        off = globally_disabled_tests() | {t.lower() for t in request.disabled_tests}
        allow = {t.lower() for t in request.enabled_tests} if request.enabled_tests is not None else None
        sensitive_ok = is_sensitive_scope_authorized(hostname)
        scope_required: dict[str, str] = {}
        disabled_ids: list[str] = []
        disabled_by_category: dict[str, list[str]] = {}
        kept = []
        for check in checks:
            cid = check.check_id.lower()
            if check.category in SENSITIVE_CATEGORIES and not sensitive_ok:
                scope_required[check.category] = (
                    f"{check.category} tests require '{hostname}' to be listed in "
                    "ACTIVE_SCAN_SENSITIVE_HOSTS (operator-controlled)."
                )
            elif cid in off or (allow is not None and cid not in allow):
                disabled_ids.append(check.check_id)
                disabled_by_category.setdefault(check.category, []).append(check.check_id)
            else:
                kept.append(check)
        checks = kept
        planned: dict[str, list[str]] = {}
        for check in checks:
            planned.setdefault(check.category, []).append(check.check_id)
        ran_ids: set[str] = set()
        errored_ids: set[str] = set()

        # 4. Execute each check in isolation.
        findings = []
        module_errors: list[ModuleError] = []
        tested_categories: set[str] = set()
        budget_exhausted = False

        async with PinnedHTTPClient(target_url, pinned_ips) as client:
            # Run discovery if enabled and not already provided
            if discovery_result is None and getattr(request, "discovery_enabled", False):
                try:
                    disc_cfg = request.discovery_config or DiscoveryConfig(
                        max_requests=min(request.limits.max_requests, 50),
                        timeout_seconds=request.limits.timeout_seconds,
                        rate_limit=request.limits.rate_limit,
                    )
                    discovery_result = await ActiveDiscoveryEngine(disc_cfg).discover(
                        target_url, pinned_ips=pinned_ips, client=client
                    )
                except Exception as exc:  # noqa: BLE001
                    module_errors.append(ModuleError(module="active_discovery", message=_describe(exc)))

            discovered_endpoints = discovery_result.endpoints if discovery_result else []
            discovered_forms = discovery_result.forms if discovery_result else []

            context = ActiveCheckContext(
                target_url=target_url,
                hostname=hostname,
                http_client=client,
                budget=budget,
                limits=request.limits,
                discovered_endpoints=discovered_endpoints,
                discovered_forms=discovered_forms,
            )


            for check in checks:
                tested_categories.add(check.category)
                ran_ids.add(check.check_id)
                wall_clock_timeout = request.limits.timeout_seconds * _CHECK_WALL_CLOCK_MULTIPLIER
                try:
                    finding = await asyncio.wait_for(
                        check.run(context), timeout=wall_clock_timeout
                    )
                except RequestBudgetExceededError as exc:
                    # Budget exhaustion stops further checks from running,
                    # but is reported, not raised — the scan still returns
                    # a structured result with whatever was found so far.
                    errored_ids.add(check.check_id)
                    module_errors.append(ModuleError(module=check.check_id, message=_describe(exc)))
                    budget_exhausted = True
                    break
                except asyncio.TimeoutError:
                    errored_ids.add(check.check_id)
                    module_errors.append(
                        ModuleError(
                            module=check.check_id,
                            message=f"Check timed out after {wall_clock_timeout}s.",
                        )
                    )
                    continue
                except Exception as exc:  # noqa: BLE001 - one check failing must not abort the scan
                    errored_ids.add(check.check_id)
                    module_errors.append(ModuleError(module=check.check_id, message=_describe(exc)))
                    continue

                if finding is not None:
                    findings.append(finding)

        completed_at = datetime.now(timezone.utc)
        duration_ms = (completed_at - started_at).total_seconds() * 1000

        # FAILED: checks ran but every one errored. PARTIAL: some errored.
        # Findings from checks that did finish are always kept.
        if ran_ids and errored_ids >= ran_ids and not findings:
            status = ScanStatus.FAILED
        elif module_errors:
            status = ScanStatus.PARTIAL
        else:
            status = ScanStatus.COMPLETED

        limitations: list[str] = []
        if errored_ids:
            limitations.append(
                f"{len(errored_ids)} of {len(ran_ids)} checks did not complete "
                "(timeout, connection failure or error); see module errors."
            )
        if budget_exhausted:
            not_run = len(checks) - len(ran_ids)
            limitations.append(
                "The request budget was exhausted"
                + (f"; {not_run} planned check(s) never ran." if not_run > 0 else ".")
            )
        for category, reason in sorted(not_testable_categories.items()):
            limitations.append(f"{category} cannot be tested actively: {reason}")
        for category, reason in sorted(scope_required.items()):
            limitations.append(f"{category} was not tested: {reason}")
        if skipped_categories:
            limitations.append(
                "No active check is implemented for: " + ", ".join(sorted(skipped_categories)) + "."
            )
        if disabled_ids:
            limitations.append("Checks disabled by configuration: " + ", ".join(sorted(disabled_ids)) + ".")
        limitations.append("Active checks are limited, non-destructive probes; they are not proof of absence.")

        return ActiveScanResult(
            status=status,
            target=target_url,
            hostname=hostname,
            findings=findings,
            tested_categories=sorted(tested_categories),
            skipped_categories=skipped_categories,
            not_testable_categories=not_testable_categories,
            module_errors=module_errors,
            limitations=limitations,
            scope_required_categories=scope_required,
            disabled_tests=sorted(disabled_ids),
            owasp_assessment=build_assessment(
                requested=request.categories,
                planned=planned,
                ran=ran_ids,
                errored=errored_ids,
                findings=findings,
                skipped=skipped_categories,
                not_testable=not_testable_categories,
                scope_required=scope_required,
                disabled_by_category=disabled_by_category,
            ),
            discovery=discovery_result,
            discovered_endpoints=discovered_endpoints,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=round(duration_ms, 2),
        )

