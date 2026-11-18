import bcrypt
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import create_access_token
from app.api.auth_schemas import TokenResponse
from app.core.config import settings
from app.core.rate_limit import enforce_rate_limit, get_client_ip
from app.database.session import get_db
from app.models.user import User

router = APIRouter(prefix="/auth", tags=["authentication"])

# Pre-computed 12-round bcrypt hash used for dummy password verification
# to prevent timing side-channels for username enumeration.
_DUMMY_BCRYPT_HASH = "$2b$12$e8Y0NrmxM4fXpM70Jb3PQuK1G3D6c5vN5xXk2f5ePZ6uH2rY4o7yS"


@router.post("/token", response_model=TokenResponse)
async def issue_access_token(
    request: Request,
    username: str = Form(min_length=1, max_length=255),
    password: str = Form(min_length=1, max_length=128),
    db: AsyncSession = Depends(get_db),
):
    """Authenticate an operator-provisioned account and issue a short-lived JWT."""
    # 1. Login rate-limiting by client IP
    client_ip = get_client_ip(request)
    await enforce_rate_limit(
        key=f"login:ip:{client_ip}",
        max_requests=settings.RATE_LIMIT_LOGIN_MAX,
        window_seconds=settings.RATE_LIMIT_LOGIN_WINDOW_SECONDS,
    )

    # 2. Look up user by username or email
    user = await db.scalar(
        select(User).where((User.username == username) | (User.email == username))
    )

    # 3. Timing-safe password verification
    valid = False
    password_bytes = password.encode("utf-8")

    if user is not None:
        try:
            valid = bcrypt.checkpw(password_bytes, user.password_hash.encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError):
            valid = False

        # Inactive or unverified users must not be authenticated
        if not (user.is_active and user.is_verified):
            valid = False
    else:
        # Constant-time dummy verification path to mitigate timing enumeration
        try:
            bcrypt.checkpw(password_bytes, _DUMMY_BCRYPT_HASH.encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError):
            pass
        valid = False

    if not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return {
        "access_token": create_access_token(user.id),
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }
