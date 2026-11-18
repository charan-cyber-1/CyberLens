"""Persistence adapter that runs existing scan engines in a background task."""

from __future__ import annotations

import asyncio
import logging
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analysis.coverage import passive_coverage
from app.analysis.engine import ScanTargetMismatchError, _origin, analyze
from app.database.database import AsyncSessionLocal
from app.models.analysis import AnalysisResult as FindingRow
from app.models.scan import DiscoveredEndpointRow, Scan, ScanStatus
from app.scanner.active.engine import ActiveTestEngine
from app.scanner.active.models import ActiveScanResult
from app.scanner.active.authorization import TargetNotAuthorizedError
from app.scanner.active.schemas import ActiveScanRequest
from app.scanner.discovery.engine import ActiveDiscoveryEngine
from app.scanner.discovery.models import DiscoveryResult

from app.scanner.exceptions import InvalidTargetError
from app.scanner.models import ScanResult
from app.scanner.models import ScanStatus as EngineStatus
from app.scanner.modules.owasp.registry import OWASP_ANALYZERS
from app.scanner.orchestrator import run_scan

logger = logging.getLogger(__name__)
session_factory: async_sessionmaker[AsyncSession] = AsyncSessionLocal
OWASP_CATEGORIES = tuple(OWASP_ANALYZERS.keys())
MAX_PERSISTED_RESULT_BYTES = 5 * 1024 * 1024
# Hard ceiling for one scan. If it is hit the scan is marked FAILED instead of
# staying RUNNING forever.
SCAN_JOB_TIMEOUT_SECONDS = 300
# A PENDING/RUNNING scan this old can no longer be alive (the job timeout above
# is far shorter), so it was lost to a crash or restart.
STALE_SCAN_MINUTES = 10
# A finished scan of the other mode (passive vs active) for the same origin is
# merged into the new scan's analysis only if it completed this recently, so an
# old result is never silently presented as current.
COMBINE_WINDOW_HOURS = 24


class ScanResultTooLargeError(ValueError):
    pass


def _passive_coverage(result) -> dict[str, str]:
    """Corrected A01-A10 coverage (placeholders/untested categories are not 'assessed')."""
    return passive_coverage(result)


async def _find_counterpart(db: AsyncSession, scan: Scan, mode: str):
    """Latest recent completed scan of the OTHER mode for the same user and origin.

    Returns (Scan row, parsed result) or None. Best effort: anything unreadable
    is skipped so combining can never make a scan fail.
    """
    other = "active" if mode == "passive" else "passive"
    cutoff = datetime.now(timezone.utc) - timedelta(hours=COMBINE_WINDOW_HOURS)
    rows = (await db.scalars(
        select(Scan).where(
            Scan.user_id == scan.user_id, Scan.mode == other, Scan.id != scan.id,
            Scan.status == ScanStatus.COMPLETED, Scan.completed_at >= cutoff,
            Scan.result_payload.is_not(None),
        ).order_by(Scan.completed_at.desc()).limit(10)
    )).all()
    here = _origin(scan.target)
    for row in rows:
        try:
            if _origin(row.target) != here:
                continue
            model = ScanResult if other == "passive" else ActiveScanResult
            parsed = model.model_validate(row.result_payload)
            if parsed.status == EngineStatus.FAILED:
                continue
            return row, parsed
        except Exception:  # noqa: BLE001 - stored payload may be old/odd; just skip it
            continue
    return None


def redact_url(value: str) -> str:
    """Remove URL fragments and query values before persisting/reporting scan data."""
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            return value
        hostname = parts.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        netloc = hostname + (f":{parts.port}" if parts.port else "")
        query = urlencode([(key, "[REDACTED]") for key, _ in parse_qsl(parts.query, keep_blank_values=True)])
        return urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except (TypeError, ValueError):
        return value


def _redact_text(value: str) -> str:
    def redact_match(match: re.Match[str]) -> str:
        raw = match.group(0)
        clean = raw.rstrip(".,);")
        return redact_url(clean) + raw[len(clean):]

    return re.sub(r"https?://[^\s<>\"']+", redact_match, value, flags=re.IGNORECASE)


def redact_result_urls(value):
    if isinstance(value, dict):
        return {
            key: _redact_text(item) if isinstance(item, str) else redact_result_urls(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_result_urls(item) for item in value]
    return _redact_text(value) if isinstance(value, str) else value


async def execute_scan_job(
    scan_id: str,
    target: str,
    mode: str,
    categories: list[str],
) -> None:
    """Run one scan job. Whatever goes wrong, the scan must not stay RUNNING."""
    try:
        await _run_scan_job(scan_id, target, mode, categories)
    except asyncio.CancelledError:
        await _force_fail(scan_id, "SCAN_CANCELLED", "The scan was interrupted before it finished.")
        raise
    except Exception as exc:  # noqa: BLE001 - last line of defence for the background task
        logger.error("Scan job crashed (scan_id=%s, error_type=%s)", scan_id, type(exc).__name__)
        await _force_fail(scan_id, "SCAN_FAILED", "The scan could not be completed. Check its module status and retry.")


async def _persist_discovery_endpoints(db: AsyncSession, scan: Scan, discovery_payload: dict | None) -> None:

    if not discovery_payload:
        return
    scan.discovery_payload = redact_result_urls(discovery_payload)
    endpoints = discovery_payload.get("endpoints") or []
    if endpoints:
        await db.execute(delete(DiscoveredEndpointRow).where(DiscoveredEndpointRow.scan_id == scan.id))
        for ep in endpoints:
            db.add(DiscoveredEndpointRow(
                scan_id=scan.id,
                url=redact_result_urls(ep.get("url", ""))[:2048],
                path=ep.get("path", "/")[:1024],
                method=ep.get("method", "GET")[:10],
                parameters=ep.get("parameters"),
                content_type=ep.get("content_type"),
                source=ep.get("source", "crawler")[:50],
                status_code=ep.get("status_code"),
                depth=ep.get("depth", 0),
            ))


async def _run_scan_job(
    scan_id: str,
    target: str,
    mode: str,
    categories: list[str],
) -> None:
    """Run one bounded scanner job and persist raw output plus normalized findings."""
    async with session_factory() as db:
        scan = await db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.now(timezone.utc)
        scan.progress = 5
        scan.current_phase = "starting"
        await db.commit()

        try:
            if mode == "passive":
                result = await asyncio.wait_for(run_scan(target), timeout=SCAN_JOB_TIMEOUT_SECONDS)
                passive_result, active_result = result, None
            elif mode == "discovery":
                scan.current_phase = "active_discovery"
                scan.progress = 30
                await db.commit()
                discovery = await asyncio.wait_for(
                    ActiveDiscoveryEngine().discover(target), timeout=SCAN_JOB_TIMEOUT_SECONDS
                )
                discovery_payload = redact_result_urls(discovery.model_dump(mode="json"))
                await _persist_discovery_endpoints(db, scan, discovery_payload)
                scan.result_payload = {
                    "status": discovery.status,
                    "discovery": discovery_payload,
                    "module_errors": discovery_payload.get("module_errors", []),
                    "limitations": discovery_payload.get("limitations", []),
                }
                analysis_result = analyze()
                analysis_result.target = target
                analysis_result.summary.notes.append("Standalone active discovery mapping completed.")
                scan.analysis_payload = redact_result_urls(analysis_result.model_dump(mode="json"))
                scan.coverage_payload = analysis_result.owasp_coverage
                scan.status = ScanStatus.COMPLETED
                scan.progress = 100
                scan.current_phase = "completed_with_errors" if discovery.status == "partial" else "completed"
                scan.completed_at = datetime.now(timezone.utc)
                await db.commit()
                return
            else:
                scan.current_phase = "active_testing"
                scan.progress = 30
                await db.commit()
                active_request = ActiveScanRequest(target=target, categories=categories, discovery_enabled=True)
                result = await asyncio.wait_for(
                    ActiveTestEngine().run(active_request), timeout=SCAN_JOB_TIMEOUT_SECONDS
                )
                passive_result, active_result = None, result
            result_payload = redact_result_urls(result.model_dump(mode="json"))

            # Unified analysis: when a recent scan of the other mode exists for the
            # same origin, analyse both together. This scan's stored raw result is
            # still only its own; the combined view lives in analysis/coverage.
            analysis_result = None
            if result.status != EngineStatus.FAILED:
                try:
                    match = await _find_counterpart(db, scan, mode)
                    if match is not None:
                        row, other_result = match
                        if mode == "passive":
                            active_result = other_result
                        else:
                            passive_result = other_result
                        analysis_result = analyze(scan=passive_result, active=active_result)
                        analysis_result.summary.notes.append(
                            f"Combined with the {row.mode} scan {row.id} completed "
                            f"{row.completed_at:%Y-%m-%d %H:%M} UTC."
                        )
                except ScanTargetMismatchError:
                    analysis_result = None
                except Exception as exc:  # noqa: BLE001 - combining is optional
                    logger.warning("Could not combine scans (scan_id=%s, error_type=%s)", scan_id, type(exc).__name__)
                    analysis_result = None
                    passive_result, active_result = (result, None) if mode == "passive" else (None, result)
            if analysis_result is None:
                analysis_result = analyze(scan=passive_result, active=active_result)
            coverage = analysis_result.owasp_coverage

            analysis_payload = redact_result_urls(analysis_result.model_dump(mode="json"))
            serialized_data = json.dumps(
                {"result": result_payload, "analysis": analysis_payload},
                separators=(",", ":"), ensure_ascii=False,
            )
            if len(serialized_data.encode("utf-8")) > MAX_PERSISTED_RESULT_BYTES:
                raise ScanResultTooLargeError

            if result.status == EngineStatus.FAILED:
                # Every module failed. Keep the raw result (it lists the module
                # errors) so the user can see why, but store no findings.
                scan.result_payload = result_payload
                scan.coverage_payload = coverage
                scan.status = ScanStatus.FAILED
                scan.progress = 100
                scan.current_phase = "failed"
                scan.error_code = "ALL_MODULES_FAILED"
                scan.error_message = _failure_summary(result_payload)
                scan.completed_at = datetime.now(timezone.utc)
                await db.commit()
                return

            scan.progress = 85
            scan.current_phase = "persisting_results"
            scan.result_payload = result_payload
            scan.analysis_payload = analysis_payload
            scan.coverage_payload = coverage

            # Persist discovery endpoints if present in the active scan result
            discovery_data = getattr(result, "discovery", None)
            if discovery_data is not None:
                disc_payload = discovery_data.model_dump(mode="json") if hasattr(discovery_data, "model_dump") else discovery_data
                await _persist_discovery_endpoints(db, scan, disc_payload)
            elif isinstance(result_payload, dict) and result_payload.get("discovery"):
                await _persist_discovery_endpoints(db, scan, result_payload["discovery"])

            await db.execute(delete(FindingRow).where(FindingRow.scan_id == scan.id))

            for finding in analysis_result.findings:
                stable_code = str(uuid.uuid5(uuid.NAMESPACE_URL, finding.id))
                db.add(FindingRow(
                    scan_id=scan.id,
                    finding_code=stable_code,
                    title=redact_result_urls(finding.title)[:255],
                    category=finding.owasp_category or "unmapped",
                    severity=finding.severity,
                    confidence=finding.confidence[:20],
                    description=redact_result_urls(finding.description),
                    evidence=redact_result_urls(
                        "\n".join(dict.fromkeys(ref.summary for ref in finding.evidence if ref.summary))
                    ) or None,
                    recommendation=redact_result_urls(finding.recommendation) if finding.recommendation else None,
                    analysis_metadata=redact_result_urls(finding.model_dump(mode="json")),
                ))
            # A partial scan is stored as COMPLETED (the DB enum is unchanged);
            # the API reports it as partial using result_payload["status"].
            scan.status = ScanStatus.COMPLETED
            scan.progress = 100
            scan.current_phase = "completed_with_errors" if result.status == EngineStatus.PARTIAL else "completed"
            scan.error_code = None
            scan.error_message = None
            scan.completed_at = datetime.now(timezone.utc)
            await db.commit()
        except InvalidTargetError:
            await _mark_failed(db, scan, "INVALID_TARGET", "Target validation or public-address checks failed.")
        except TargetNotAuthorizedError as exc:
            await _mark_failed(db, scan, exc.code, exc.reason)
        except ScanResultTooLargeError:
            await _mark_failed(db, scan, "RESULT_TOO_LARGE", "The scan output exceeds the 5 MiB storage limit.")
        except asyncio.TimeoutError:
            await _mark_failed(
                db, scan, "SCAN_TIMEOUT",
                f"The scan did not finish within {SCAN_JOB_TIMEOUT_SECONDS} seconds and was stopped.",
            )
        except Exception as exc:
            logger.error("Scan job failed (scan_id=%s, error_type=%s)", scan_id, type(exc).__name__)
            await _mark_failed(db, scan, "SCAN_FAILED", "The scan could not be completed. Check its module status and retry.")


def _failure_summary(result_payload: dict) -> str:
    errors = result_payload.get("module_errors") or []
    if not errors:
        return "No scanner module produced usable results."
    first = errors[0]
    text = f"No scanner module produced usable results. First error ({first.get('module')}): {first.get('message')}"
    return text[:500]


async def _force_fail(scan_id: str, code: str, message: str) -> None:
    """Best effort: mark a still-active scan FAILED using a fresh session.

    Used when the normal failure path itself broke (for example the database
    dropped mid-job). Never raises.
    """
    try:
        async with session_factory() as db:
            scan = await db.get(Scan, scan_id)
            if scan is None or scan.status not in (ScanStatus.PENDING, ScanStatus.RUNNING):
                return
            scan.status = ScanStatus.FAILED
            scan.progress = 100
            scan.current_phase = "failed"
            scan.error_code = code
            scan.error_message = message
            scan.completed_at = datetime.now(timezone.utc)
            await db.commit()
    except Exception as exc:  # noqa: BLE001
        logger.error("Could not mark scan failed (scan_id=%s, error_type=%s)", scan_id, type(exc).__name__)


async def fail_orphaned_scans(db: AsyncSession, max_age_minutes: int = STALE_SCAN_MINUTES) -> int:
    """Mark PENDING/RUNNING scans that stopped updating as FAILED (lost to a crash or restart)."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=max_age_minutes)
    result = await db.execute(
        update(Scan)
        .where(Scan.status.in_((ScanStatus.PENDING, ScanStatus.RUNNING)), Scan.updated_at < cutoff)
        .values(
            status=ScanStatus.FAILED, progress=100, current_phase="failed",
            error_code="SCAN_INTERRUPTED",
            error_message="The scan stopped unexpectedly (server restart or crash). Please run it again.",
            completed_at=now,
        )
    )
    await db.commit()
    return result.rowcount or 0


async def _mark_failed(db: AsyncSession, scan: Scan, code: str, message: str) -> None:
    scan_id = scan.id
    await db.rollback()
    scan = await db.get(Scan, scan_id)
    if scan is None:
        return
    scan.status = ScanStatus.FAILED
    scan.progress = 100
    scan.current_phase = "failed"
    scan.error_code = code
    scan.error_message = message
    scan.completed_at = datetime.now(timezone.utc)
    await db.commit()
