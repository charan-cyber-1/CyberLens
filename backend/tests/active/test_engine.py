import pytest

from app.scanner.active.authorization import TargetNotAuthorizedError
from app.scanner.active.engine import ActiveTestEngine
from app.scanner.active.schemas import ActiveScanRequest, LimitsSpec


@pytest.mark.asyncio
async def test_unauthorized_target_raises_before_any_check_runs():
    engine = ActiveTestEngine()
    request = ActiveScanRequest(target="https://example.com/", categories=["A05"])
    with pytest.raises(TargetNotAuthorizedError):
        await engine.run(request)


@pytest.mark.asyncio
async def test_dns_rebinding_answer_is_rejected_before_active_checks(mocker):
    from app.scanner.safe_http import UnsafeTargetError
    mocker.patch(
        "app.scanner.active.engine.resolve_public_ips",
        side_effect=UnsafeTargetError("Target resolves to a private address"),
    )
    client = mocker.patch("app.scanner.active.engine.PinnedHTTPClient")
    request = ActiveScanRequest(target="https://staging.example.com/", categories=["A05"])
    with pytest.raises(TargetNotAuthorizedError, match="private address"):
        await ActiveTestEngine().run(request)
    client.assert_not_called()


@pytest.mark.asyncio
async def test_unimplemented_category_is_skipped_not_errored(mocker):
    # A05 has a real check; something like a made-up category name would fail
    # schema validation, so instead verify via the planner directly for an
    # OWASP category with no registered checks (none exist beyond the 6
    # implemented here + the 4 explicitly not_testable ones -- there are none
    # left, so we simulate an empty registry for this one category).
    from app.scanner.active import planner

    mocker.patch.object(planner, "_NOT_TESTABLE_CATEGORIES", {})
    mocker.patch(
        "app.scanner.active.planner.get_checks_for_category", return_value=[]
    )
    checks, skipped, not_testable = planner.plan_checks(["A05"])
    assert checks == []
    assert skipped == ["A05"]
    assert not_testable == {}


@pytest.mark.asyncio
async def test_not_testable_categories_reported_correctly():
    from app.scanner.active.planner import plan_checks

    checks, skipped, not_testable = plan_checks(["A02", "A04", "A08", "A09"])
    assert checks == []
    assert skipped == []
    assert set(not_testable.keys()) == {"A02", "A04", "A08", "A09"}


@pytest.mark.asyncio
async def test_checks_are_registered_and_selected_for_their_category():
    from app.scanner.active.planner import plan_checks

    checks, skipped, not_testable = plan_checks(["A05"])
    assert len(checks) == 1
    assert checks[0].category == "A05"
    assert checks[0].check_id == "a05-exposed-env-file"


@pytest.mark.asyncio
async def test_one_check_failing_does_not_abort_the_scan(mocker):
    engine = ActiveTestEngine()

    async def boom(self, context):
        raise RuntimeError("simulated check failure")

    mocker.patch(
        "app.scanner.active.checks.a05.exposed_env_file.ExposedEnvFileCheck.run", boom
    )
    # Force a real HTTP call to fail fast rather than hit the network by
    # pointing at a closed local port.
    request = ActiveScanRequest(
        target="http://staging.example.com/", categories=["A05"],
        limits=LimitsSpec(max_requests=5, timeout_seconds=1, rate_limit=20),
    )
    result = await engine.run(request)

    # The only check that ran errored, so nothing completed successfully.
    assert result.status.value == "failed"
    assert any(e.module == "a05-exposed-env-file" for e in result.module_errors)
    assert result.findings == []


@pytest.mark.asyncio
async def test_check_timeout_is_recorded_as_module_error(mocker):
    import asyncio

    engine = ActiveTestEngine()

    async def hang(self, context):
        await asyncio.sleep(10)

    mocker.patch(
        "app.scanner.active.checks.a05.exposed_env_file.ExposedEnvFileCheck.run", hang
    )
    request = ActiveScanRequest(
        target="http://staging.example.com/", categories=["A05"],
        limits=LimitsSpec(max_requests=5, timeout_seconds=0.05, rate_limit=20),
    )
    result = await engine.run(request)

    assert any("timed out" in e.message for e in result.module_errors)


@pytest.mark.asyncio
async def test_result_stays_structured_with_mixed_categories(mocker):
    engine = ActiveTestEngine()

    async def no_finding(self, context):
        return None

    mocker.patch(
        "app.scanner.active.checks.a05.exposed_env_file.ExposedEnvFileCheck.run", no_finding
    )
    request = ActiveScanRequest(
        target="http://staging.example.com/",
        categories=["A02", "A05", "A09"],
        limits=LimitsSpec(max_requests=5, timeout_seconds=1, rate_limit=20),
    )
    result = await engine.run(request)

    assert result.tested_categories == ["A05"]
    assert set(result.not_testable_categories.keys()) == {"A02", "A09"}
    assert result.findings == []
    # Always JSON-serializable end to end.
    result.model_dump(mode="json")
