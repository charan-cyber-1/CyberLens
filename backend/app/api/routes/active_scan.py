import hmac

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field, HttpUrl



from app.core.concurrency import reserve_scan_slot
from app.core.config import settings
from app.core.rate_limit import enforce_rate_limit, get_client_ip
from app.scanner.active.authorization import TargetNotAuthorizedError
from app.scanner.active.engine import ActiveTestEngine
from app.scanner.active.schemas import ActiveScanRequest
from app.scanner.discovery.engine import ActiveDiscoveryEngine
from app.scanner.discovery.models import DiscoveryConfig

router = APIRouter()


class ActiveDiscoveryRequest(BaseModel):
    target: HttpUrl
    config: DiscoveryConfig = Field(default_factory=DiscoveryConfig)



def require_active_scan_key(
    x_active_scan_key: str | None = Header(default=None, alias="X-Active-Scan-Key"),
) -> None:
    configured = settings.ACTIVE_SCAN_API_KEY
    if not configured:
        raise HTTPException(
            status_code=503,
            detail={"success": False, "error": {
                "code": "ACTIVE_SCAN_NOT_CONFIGURED",
                "message": "Active scanning is disabled until an operator configures its API key.",
            }},
        )
    if not x_active_scan_key or not hmac.compare_digest(x_active_scan_key, configured):
        raise HTTPException(
            status_code=401,
            detail={"success": False, "error": {
                "code": "ACTIVE_SCAN_AUTH_REQUIRED",
                "message": "A valid X-Active-Scan-Key header is required.",
            }},
            headers={"WWW-Authenticate": "ApiKey"},
        )


@router.post("/active-scan")
async def create_active_scan(
    request: ActiveScanRequest,
    raw_request: Request,
    _: None = Depends(require_active_scan_key),
):
    """
    Run safe, non-destructive active checks against exactly the target
    URL supplied — never a different host. The target still has to pass
    both API-key authentication and exact operator-configured public-host
    scope checks before network access. Non-public IP ranges are prohibited.
    
    Protected by rate limiting and global/per-client concurrency controls.
    """
    client_ip = get_client_ip(raw_request)
    await enforce_rate_limit(
        key=f"active_scan:ip:{client_ip}",
        max_requests=settings.RATE_LIMIT_ACTIVE_SCAN_MAX,
        window_seconds=settings.RATE_LIMIT_ACTIVE_SCAN_WINDOW_SECONDS,
    )

    async with reserve_scan_slot(user_id=f"active_ip:{client_ip}"):
        engine = ActiveTestEngine()
        try:
            result = await engine.run(request)
        except TargetNotAuthorizedError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "success": False,
                    "error": {"code": exc.code, "message": exc.reason},
                },
            ) from exc

        return result.model_dump(mode="json")


@router.post("/active-discovery")
async def create_active_discovery(
    request: ActiveDiscoveryRequest,
    raw_request: Request,
    _: None = Depends(require_active_scan_key),
):
    """
    Run active discovery against an authorized public target.
    Discovers links, routes, HTML forms, input fields, URL parameters,
    robots.txt entries, sitemap entries, and JS references without submitting forms.
    """
    client_ip = get_client_ip(raw_request)
    await enforce_rate_limit(
        key=f"active_discovery:ip:{client_ip}",
        max_requests=settings.RATE_LIMIT_ACTIVE_SCAN_MAX,
        window_seconds=settings.RATE_LIMIT_ACTIVE_SCAN_WINDOW_SECONDS,
    )

    async with reserve_scan_slot(user_id=f"active_ip:{client_ip}"):
        engine = ActiveDiscoveryEngine(request.config)
        try:
            result = await engine.discover(str(request.target))
        except TargetNotAuthorizedError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "success": False,
                    "error": {"code": exc.code, "message": exc.reason},
                },
            ) from exc

        return result.model_dump(mode="json")

