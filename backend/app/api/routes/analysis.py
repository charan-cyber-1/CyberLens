from fastapi import APIRouter, Depends, HTTPException

from app.analysis.engine import ScanTargetMismatchError, analyze
from app.analysis.models import AnalysisRequest
from app.api.auth import get_current_user
from app.core.config import settings
from app.core.rate_limit import enforce_rate_limit
from app.models.user import User

router = APIRouter()


@router.post("/analysis")
async def create_analysis(
    request: AnalysisRequest,
    user: User = Depends(get_current_user),
):
    """Analyze already-produced passive and/or active scan results (stateless).
    
    Protected by JWT authentication and per-user rate limiting.
    """
    await enforce_rate_limit(
        key=f"analysis:user:{user.id}",
        max_requests=settings.RATE_LIMIT_ANALYSIS_MAX,
        window_seconds=settings.RATE_LIMIT_ANALYSIS_WINDOW_SECONDS,
    )

    if request.scan is None and request.active is None:
        raise HTTPException(
            status_code=400,
            detail={"success": False,
                    "error": {"code": "NO_SCAN_DATA", "message": "Provide 'scan' and/or 'active' results."}},
        )
    try:
        result = analyze(request.scan, request.active)
    except ScanTargetMismatchError as exc:
        raise HTTPException(
            status_code=400,
            detail={"success": False,
                    "error": {"code": "SCAN_TARGET_MISMATCH", "message": str(exc)}},
        ) from exc
    return result.model_dump(mode="json")
