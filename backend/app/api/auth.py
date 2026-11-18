"""JWT authentication for user-owned scan history and reports."""

from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import ExpiredSignatureError, JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.database.session import get_db
from app.models.user import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token", auto_error=False)
_INSECURE_DEFAULT = "change-me-in-.env"
_SUPPORTED_ALGORITHMS = {"HS256", "HS384", "HS512"}


def _auth_configured() -> bool:
    """Validate that JWT configuration is safe and non-default."""
    secret = settings.JWT_SECRET_KEY
    if not secret or secret == _INSECURE_DEFAULT or secret.startswith("replace-with-"):
        return False
    if len(secret.encode("utf-8")) < 32:
        return False
    if settings.JWT_ALGORITHM not in _SUPPORTED_ALGORITHMS:
        return False
    return True


def create_access_token(user_id: str) -> str:
    """Issue a signed JWT access token with type and subject validation."""
    if not _auth_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="User authentication is not configured.",
        )
    if not user_id or not isinstance(user_id, str):
        raise ValueError("Valid user_id is required to create an access token.")
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        "type": "access",
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


async def get_current_user(
    token: str | None = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Authenticate bearer JWT and return the verified, active User."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid bearer authentication is required.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not _auth_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="User authentication is not configured.",
        )
    if not token:
        raise unauthorized

    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
        user_id = payload.get("sub")
        token_type = payload.get("type")
        if not user_id or not isinstance(user_id, str) or token_type != "access":
            raise unauthorized
    except (ExpiredSignatureError, JWTError) as exc:
        raise unauthorized from exc

    user = await db.scalar(
        select(User).where(
            User.id == user_id,
            User.is_active.is_(True),
            User.is_verified.is_(True),
        )
    )
    if user is None:
        raise unauthorized
    return user
