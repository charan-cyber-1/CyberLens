from __future__ import annotations

from collections import Counter
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_current_user
from app.api.routes.active_scan import require_active_scan_key
from app.core.concurrency import check_persisted_scan_concurrency
from app.core.config import settings
from app.core.rate_limit import enforce_rate_limit
from app.database.session import get_db
from app.models.analysis import AnalysisResult as FindingRow
from app.models.scan import DiscoveredEndpointRow, Scan, ScanStatus
from app.models.user import User
from app.scanner.active.authorization import TargetNotAuthorizedError, check_target_authorized
from app.services.scan_jobs import OWASP_CATEGORIES, execute_scan_job, fail_orphaned_scans, redact_url
from app.api.dashboard_schemas import (
    DashboardSummary,
    DiscoveredEndpointItem,
    DiscoveredEndpointPage,
    DiscoveredFormItem,
    FindingPage,
    OwaspCoverageItem,
    OwaspCoverageResponse,
    ScanCreateRequest,
    ScanCreateResponse,
    ScanDetailResponse,
    ScanHistoryItem,
    ScanHistoryPage,
    ScanStatusResponse,
)
from app.analysis.coverage import is_assessed
from app.analysis.models import SEVERITY_ORDER, NormalizedFinding


router = APIRouter(tags=["dashboard", "scan history"])
SEVERITIES = SEVERITY_ORDER  # critical, high, medium, low, info
_CONFIDENCE_ORDER = ("confirmed", "high", "medium", "low", "not_testable")
OWASP_NAMES = (
    "Broken Access Control", "Cryptographic Failures", "Injection", "Insecure Design",
    "Security Misconfiguration", "Vulnerable and Outdated Components",
    "Identification and Authentication Failures", "Software and Data Integrity Failures",
    "Security Logging and Monitoring Failures", "Server-Side Request Forgery (SSRF)",
)


def _risk(scan: Scan) -> tuple[int | None, str | None]:
    summary = (scan.analysis_payload or {}).get("summary", {})
    return summary.get("risk_score"), summary.get("risk_level")


def result_details(scan: Scan) -> tuple[bool, list[dict], list[str]]:
    """(partial, module_errors, limitations) taken from the stored scanner result."""
    payload = scan.result_payload or {}
    errors = [e for e in (payload.get("module_errors") or []) if isinstance(e, dict)]
    partial = scan.status == ScanStatus.COMPLETED and payload.get("status") == "partial"
    limitations = [str(item) for item in (payload.get("limitations") or [])]
    return partial, errors, limitations


def _history_item(scan: Scan) -> ScanHistoryItem:
    risk_score, risk_level = _risk(scan)
    partial, module_errors, _ = result_details(scan)
    return ScanHistoryItem(
        id=scan.id, target=scan.target, mode=scan.mode,
        status=scan.status.value, progress=scan.progress,
        current_phase=scan.current_phase, created_at=scan.created_at,
        started_at=scan.started_at, completed_at=scan.completed_at,
        risk_score=risk_score, risk_level=risk_level,
        error_code=scan.error_code, error_message=scan.error_message,
        partial=partial, module_error_count=len(module_errors),
    )


async def _owned_scan(db: AsyncSession, user: User, scan_id: str) -> Scan:
    scan = await db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.post("/scans", response_model=ScanCreateResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_persisted_scan(
    request: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    await enforce_rate_limit(
        key=f"persisted_scan:user:{user.id}",
        max_requests=settings.RATE_LIMIT_PERSISTED_SCAN_MAX,
        window_seconds=settings.RATE_LIMIT_PERSISTED_SCAN_WINDOW_SECONDS,
    )
    # Scans lost to a crash/restart would otherwise count against the
    # concurrency limits forever.
    await fail_orphaned_scans(db)
    await check_persisted_scan_concurrency(db, user.id)

    target = str(request.target)
    if request.mode in ("active", "discovery"):
        # The shared operator key enables active scanning/discovery but stays server-side.
        # This user-owned route is authenticated by the verified user's JWT.
        if not settings.ACTIVE_SCAN_API_KEY:
            require_active_scan_key()
        try:
            check_target_authorized(target)
        except TargetNotAuthorizedError as exc:
            raise HTTPException(status_code=403, detail={"code": exc.code, "message": exc.reason}) from exc

    scan = Scan(
        user_id=user.id,
        target=redact_url(target),
        mode=request.mode,
        status=ScanStatus.PENDING,
        progress=0,
        current_phase="queued",
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    background_tasks.add_task(execute_scan_job, scan.id, target, request.mode, request.categories)
    return ScanCreateResponse(
        id=scan.id, target=scan.target, mode=scan.mode, status=scan.status.value,
        progress=scan.progress, status_url=f"/api/scans/{scan.id}/status",
    )


@router.get("/scans", response_model=ScanHistoryPage)
async def scan_history(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    offset: int = Query(default=0, ge=0, le=100_000),
    limit: int = Query(default=20, ge=1, le=100),
    status_filter: ScanStatus | None = Query(default=None, alias="status"),
    mode: Literal["passive", "active"] | None = None,
    target: str | None = Query(default=None, min_length=1, max_length=255),
    sort_by: Literal["created_at", "completed_at", "target", "status"] = "created_at",
    order: Literal["asc", "desc"] = "desc",
):
    conditions = [Scan.user_id == user.id]
    if status_filter is not None:
        conditions.append(Scan.status == status_filter)
    if mode is not None:
        conditions.append(Scan.mode == mode)
    if target is not None:
        conditions.append(Scan.target.ilike(f"%{target}%"))
    sort_column = getattr(Scan, sort_by)
    ordering = sort_column.asc().nulls_last() if order == "asc" else sort_column.desc().nulls_last()
    total = await db.scalar(select(func.count()).select_from(Scan).where(*conditions)) or 0
    scans = (await db.scalars(
        select(Scan).where(*conditions).order_by(ordering, Scan.id).offset(offset).limit(limit)
    )).all()
    return ScanHistoryPage(items=[_history_item(scan) for scan in scans], total=total, offset=offset, limit=limit)


@router.get("/scans/{scan_id}/status", response_model=ScanStatusResponse)
async def scan_status(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = await _owned_scan(db, user, str(scan_id))
    partial, module_errors, _ = result_details(scan)
    return ScanStatusResponse(
        id=scan.id, status=scan.status.value, progress=scan.progress,
        current_phase=scan.current_phase, error_code=scan.error_code,
        error_message=scan.error_message, started_at=scan.started_at,
        completed_at=scan.completed_at, updated_at=scan.updated_at,
        partial=partial, module_error_count=len(module_errors),
    )


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
async def scan_detail(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = await _owned_scan(db, user, str(scan_id))
    data = _history_item(scan).model_dump()
    ep_count = await db.scalar(
        select(func.count()).select_from(DiscoveredEndpointRow).where(DiscoveredEndpointRow.scan_id == scan.id)
    ) or 0
    return ScanDetailResponse(
        **data, result=scan.result_payload, analysis=scan.analysis_payload,
        owasp_coverage=scan.coverage_payload or {},
        discovery=scan.discovery_payload,
        discovered_endpoints_count=ep_count,
    )


@router.get("/scans/{scan_id}/endpoints", response_model=DiscoveredEndpointPage)
async def scan_endpoints(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    method: str | None = Query(default=None),
    source: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=255),
    offset: int = Query(default=0, ge=0, le=100_000),
    limit: int = Query(default=50, ge=1, le=100),
):
    scan = await _owned_scan(db, user, str(scan_id))
    conditions = [DiscoveredEndpointRow.scan_id == scan.id]
    if method:
        conditions.append(DiscoveredEndpointRow.method == method.upper())
    if source:
        conditions.append(DiscoveredEndpointRow.source == source.lower())
    if search:
        conditions.append(DiscoveredEndpointRow.path.ilike(f"%{search}%"))

    total = await db.scalar(select(func.count()).select_from(DiscoveredEndpointRow).where(*conditions)) or 0
    rows = (await db.scalars(
        select(DiscoveredEndpointRow)
        .where(*conditions)
        .order_by(DiscoveredEndpointRow.path, DiscoveredEndpointRow.method)
        .offset(offset).limit(limit)
    )).all()
    return DiscoveredEndpointPage(
        items=[
            DiscoveredEndpointItem(
                id=r.id, scan_id=r.scan_id, url=r.url, path=r.path,
                method=r.method, parameters=r.parameters or [],
                content_type=r.content_type, source=r.source,
                status_code=r.status_code, depth=r.depth,
            )
            for r in rows
        ],
        total=total, offset=offset, limit=limit,
    )


@router.get("/scans/{scan_id}/forms", response_model=list[DiscoveredFormItem])
async def scan_forms(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = await _owned_scan(db, user, str(scan_id))
    forms_raw = (scan.discovery_payload or {}).get("forms") or []
    return [
        DiscoveredFormItem(
            id=f.get("id", ""),
            action=f.get("action", ""),
            method=f.get("method", "GET"),
            enctype=f.get("enctype"),
            inputs=f.get("inputs", []),
            source_url=f.get("source_url", ""),
        )
        for f in forms_raw
    ]



@router.get("/scans/{scan_id}/findings", response_model=FindingPage)
async def scan_findings(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None,
    category: str | None = Query(default=None, pattern=r"^A(0[1-9]|10)$"),
    offset: int = Query(default=0, ge=0, le=100_000),
    limit: int = Query(default=50, ge=1, le=100),
):
    scan = await _owned_scan(db, user, str(scan_id))
    conditions = [FindingRow.scan_id == scan.id]
    if severity:
        conditions.append(FindingRow.severity == severity)
    if category:
        conditions.append(FindingRow.category.like(f"{category}%"))
    total = await db.scalar(select(func.count()).select_from(FindingRow).where(*conditions)) or 0
    rows = (await db.scalars(
        select(FindingRow).where(*conditions)
        # Sort by real severity rank (the column is text: alphabetical order would
        # put "info" between "high" and "low"), then by confidence.
        .order_by(
            case({name: i for i, name in enumerate(SEVERITIES)}, value=FindingRow.severity, else_=len(SEVERITIES)),
            case({name: i for i, name in enumerate(_CONFIDENCE_ORDER)}, value=FindingRow.confidence,
                 else_=len(_CONFIDENCE_ORDER)),
            FindingRow.title, FindingRow.id,
        )
        .offset(offset).limit(limit)
    )).all()
    return FindingPage(
        items=[NormalizedFinding.model_validate(row.analysis_metadata) for row in rows],
        total=total, offset=offset, limit=limit,
    )


@router.get("/dashboard", response_model=DashboardSummary)
@router.get("/dashboard/summary", response_model=DashboardSummary)
async def dashboard_summary(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    total = await db.scalar(select(func.count()).select_from(Scan).where(Scan.user_id == user.id)) or 0
    status_rows = (await db.execute(
        select(Scan.status, func.count()).where(Scan.user_id == user.id).group_by(Scan.status)
    )).all()
    status_counts = {item.value: 0 for item in ScanStatus}
    status_counts.update({item.value: count for item, count in status_rows})
    severity_rows = (await db.execute(
        select(FindingRow.severity, func.count()).join(Scan, Scan.id == FindingRow.scan_id)
        .where(Scan.user_id == user.id).group_by(FindingRow.severity)
    )).all()
    severity_counts = {severity: 0 for severity in SEVERITIES}
    severity_counts.update({severity: count for severity, count in severity_rows})
    latest = await db.scalar(
        select(Scan).where(Scan.user_id == user.id, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.completed_at.desc(), Scan.created_at.desc()).limit(1)
    )
    risk_score, risk_level = _risk(latest) if latest else (None, None)
    return DashboardSummary(
        total_scans=total, scan_status=status_counts, latest_risk_score=risk_score,
        latest_risk_level=risk_level, severity_distribution=severity_counts,
    )


@router.get("/dashboard/owasp", response_model=OwaspCoverageResponse)
async def dashboard_owasp_coverage(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scans = (await db.scalars(select(Scan.coverage_payload).where(Scan.user_id == user.id))).all()
    coverage: dict[str, Counter] = {category: Counter() for category in OWASP_CATEGORIES}
    for coverage_payload in scans:
        for category, assessment_status in (coverage_payload or {}).items():
            if category in coverage and assessment_status not in {"not_reported", "not_requested"}:
                coverage[category][assessment_status] += 1
    # Informational notes (e.g. "requires active testing") are not findings.
    counts = (await db.execute(
        select(FindingRow.category, func.count()).join(Scan, Scan.id == FindingRow.scan_id)
        .where(Scan.user_id == user.id, FindingRow.severity != "info").group_by(FindingRow.category)
    )).all()
    finding_counts = {category[:3]: count for category, count in counts if category[:3] in coverage}
    items = [OwaspCoverageItem(
        category=category, name=OWASP_NAMES[int(category[1:]) - 1],
        # Only statuses meaning a real check ran; not_testable / scope_required /
        # disabled / incomplete / errors stay visible in status_counts but do not count.
        scans_assessed=sum(n for status_name, n in coverage[category].items() if is_assessed(status_name)),
        finding_count=finding_counts.get(category, 0),
        status_counts=dict(coverage[category]),
    ) for category in OWASP_CATEGORIES]
    return OwaspCoverageResponse(items=items)

