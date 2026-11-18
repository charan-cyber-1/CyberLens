from fastapi import APIRouter, Depends, HTTPException

from app.api.auth import get_current_user
from app.api.routes.active_scan import router as active_scan_router
from app.api.routes.analysis import router as analysis_router
from app.api.routes.auth import router as auth_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.report import router as report_router
from app.core.concurrency import reserve_scan_slot
from app.core.config import settings
from app.core.rate_limit import enforce_rate_limit
from app.models.user import User
from app.schemas import ScanRequest
from app.scanner.exceptions import InvalidTargetError
from app.scanner.orchestrator import run_scan

api_router = APIRouter(prefix="/api")
api_router.include_router(active_scan_router)
api_router.include_router(analysis_router)
api_router.include_router(auth_router)
api_router.include_router(dashboard_router)
api_router.include_router(report_router)


@api_router.post("/scan")
async def create_scan(
    request: ScanRequest,
    user: User = Depends(get_current_user),
):
    """
    Run a full passive scan (URL validation -> website info -> WHOIS ->
    DNS -> SSL/TLS -> HTTP headers -> OWASP analysis -> features) and
    return the normalized result.

    Protected by JWT authentication, rate limiting, and global/per-user
    concurrency controls.
    """
    await enforce_rate_limit(
        key=f"scan:user:{user.id}",
        max_requests=settings.RATE_LIMIT_SCAN_MAX,
        window_seconds=settings.RATE_LIMIT_SCAN_WINDOW_SECONDS,
    )

    async with reserve_scan_slot(user_id=user.id):
        try:
            result = await run_scan(str(request.target))
        except InvalidTargetError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "success": False,
                    "error": {"code": "INVALID_TARGET", "message": str(exc)},
                },
            ) from exc

        return result.model_dump(mode="json")
