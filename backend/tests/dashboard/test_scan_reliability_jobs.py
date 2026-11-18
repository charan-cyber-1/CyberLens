"""
Step 2 (scan reliability): background job status handling and reports.
Scanner calls are mocked; the DB is the in-memory SQLite from conftest.
"""

import asyncio
from datetime import datetime, timezone

import pytest

from app.models.scan import Scan, ScanStatus
from app.scanner.models import ModuleError, ScanResult, ScanStatus as EngineStatus
from app.scanner.validators.url_validator import validate_target
from app.services import scan_jobs


def _result(status, module_errors=(), limitations=()):
    now = datetime.now(timezone.utc)
    return ScanResult(
        status=status,
        target=validate_target("https://public.example/"),
        module_errors=[ModuleError(module=m, message=msg) for m, msg in module_errors],
        limitations=list(limitations),
        started_at=now, completed_at=now, duration_ms=1.0,
    )


async def _create(client, mocker, fake_scan):
    mocker.patch("app.services.scan_jobs.run_scan", fake_scan)
    created = await client.post("/api/scans", json={"target": "https://public.example/"})
    assert created.status_code == 202, created.text
    return created.json()["id"]


@pytest.mark.asyncio
async def test_partial_scan_is_completed_but_flagged_and_reported(phase7_context, mocker):
    client, _, _ = phase7_context

    async def fake_scan(_target):
        return _result(
            EngineStatus.PARTIAL,
            [("whois", "WHOIS server down")],
            ["WHOIS data could not be retrieved."],
        )

    scan_id = await _create(client, mocker, fake_scan)

    state = (await client.get(f"/api/scans/{scan_id}/status")).json()
    assert state["status"] == "completed"
    assert state["partial"] is True
    assert state["module_error_count"] == 1
    assert state["error_code"] is None
    assert state["current_phase"] == "completed_with_errors"

    history = (await client.get("/api/scans")).json()["items"][0]
    assert history["partial"] is True

    report = (await client.get(f"/api/reports/{scan_id}?format=json")).json()
    assert report["module_errors"] == [{"module": "whois", "message": "WHOIS server down"}]
    assert report["limitations"] == ["WHOIS data could not be retrieved."]
    assert report["scan"]["partial"] is True

    html = (await client.get(f"/api/reports/{scan_id}?format=html")).text
    assert "WHOIS server down" in html
    assert "Scan limitations" in html
    assert "partial" in html


@pytest.mark.asyncio
async def test_fully_successful_scan_is_not_partial(phase7_context, mocker):
    client, _, _ = phase7_context

    async def fake_scan(_target):
        return _result(EngineStatus.COMPLETED, limitations=["Passive scan only."])

    scan_id = await _create(client, mocker, fake_scan)

    state = (await client.get(f"/api/scans/{scan_id}/status")).json()
    assert state["status"] == "completed"
    assert state["partial"] is False
    assert state["module_error_count"] == 0
    assert state["current_phase"] == "completed"
    report = (await client.get(f"/api/reports/{scan_id}?format=json")).json()
    assert report["module_errors"] == []
    assert report["limitations"] == ["Passive scan only."]


@pytest.mark.asyncio
async def test_scan_where_every_module_failed_is_marked_failed(phase7_context, mocker):
    client, _, _ = phase7_context

    async def fake_scan(_target):
        return _result(
            EngineStatus.FAILED,
            [("http_fetch", "ConnectTimeout"), ("whois", "down"), ("dns", "down"), ("ssl", "down")],
        )

    scan_id = await _create(client, mocker, fake_scan)

    state = (await client.get(f"/api/scans/{scan_id}/status")).json()
    assert state["status"] == "failed"
    assert state["error_code"] == "ALL_MODULES_FAILED"
    assert "ConnectTimeout" in state["error_message"]
    detail = (await client.get(f"/api/scans/{scan_id}")).json()
    assert detail["result"]["module_errors"][0]["module"] == "http_fetch"
    assert (await client.get(f"/api/reports/{scan_id}")).status_code == 409


@pytest.mark.asyncio
async def test_scan_is_not_left_running_when_the_failure_handler_itself_breaks(phase7_context, mocker):
    client, _, _ = phase7_context

    async def crash(_target):
        raise RuntimeError("boom")

    mocker.patch("app.services.scan_jobs._mark_failed", side_effect=RuntimeError("database went away"))
    scan_id = await _create(client, mocker, crash)

    state = (await client.get(f"/api/scans/{scan_id}/status")).json()
    assert state["status"] == "failed"
    assert state["error_code"] == "SCAN_FAILED"
    assert state["completed_at"] is not None


@pytest.mark.asyncio
async def test_scan_that_runs_too_long_is_failed_instead_of_staying_running(phase7_context, mocker):
    client, _, _ = phase7_context

    async def slow(_target):
        await asyncio.sleep(5)

    mocker.patch("app.services.scan_jobs.SCAN_JOB_TIMEOUT_SECONDS", 0.05)
    scan_id = await _create(client, mocker, slow)

    state = (await client.get(f"/api/scans/{scan_id}/status")).json()
    assert state["status"] == "failed"
    assert state["error_code"] == "SCAN_TIMEOUT"


@pytest.mark.asyncio
async def test_orphaned_scans_are_failed_and_finished_scans_are_untouched(phase7_context):
    _, factory, user = phase7_context
    async with factory() as db:
        running = Scan(user_id=user.id, target="https://public.example/", mode="passive",
                       status=ScanStatus.RUNNING, progress=5)
        done = Scan(user_id=user.id, target="https://public.example/", mode="passive",
                    status=ScanStatus.COMPLETED, progress=100)
        db.add_all([running, done])
        await db.commit()
        running_id, done_id = running.id, done.id

    async with factory() as db:
        assert await scan_jobs.fail_orphaned_scans(db, max_age_minutes=0) == 1

    async with factory() as db:
        lost = await db.get(Scan, running_id)
        assert lost.status == ScanStatus.FAILED
        assert lost.error_code == "SCAN_INTERRUPTED"
        assert (await db.get(Scan, done_id)).status == ScanStatus.COMPLETED
