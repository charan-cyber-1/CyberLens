import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.config import settings
from app.core.middleware import RequestBodyLimitMiddleware
from app.services import scan_jobs

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Scans left PENDING/RUNNING by a crash or restart can never finish; fail
    # them so they do not look stuck (and block new scans) forever.
    try:
        async with scan_jobs.session_factory() as db:
            await scan_jobs.fail_orphaned_scans(db)
    except Exception as exc:  # noqa: BLE001 - never block startup on this
        logger.warning("Could not check for orphaned scans (error_type=%s)", type(exc).__name__)
    yield


app = FastAPI(
    title="CyberLens",
    version="1.0.0",
    description="Web-based vulnerability scanner",
    lifespan=lifespan,
)

cors_origins = [origin.strip() for origin in settings.CORS_ORIGINS.split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Active-Scan-Key"],
)
app.add_middleware(RequestBodyLimitMiddleware)


app.include_router(api_router)


@app.get("/")
async def root():
    return {
        "project": "CyberLens",
        "status": "Running",
        "version": "1.0.0",
        "message": "Welcome to CyberLens 🚀"
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "CyberLens Backend",
        "version": "1.0.0"
    }
