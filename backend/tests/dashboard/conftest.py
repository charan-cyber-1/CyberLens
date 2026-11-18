import uuid

import bcrypt
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.database.base import Base
from app.database.session import get_db
from app.core.config import settings
from app.main import app as fastapi_app
from app.models.user import User
from app.api.auth import get_current_user
from app.services import scan_jobs
import app.models  # noqa: F401 - register all models before create_all


@pytest.fixture
async def phase7_context(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    user = User(
        id=str(uuid.uuid4()), username="phase7-user", email="phase7@example.test",
        password_hash=bcrypt.hashpw(b"UnitTest-Password-123", bcrypt.gensalt(rounds=4)).decode(),
        is_active=True, is_verified=True,
    )
    async with factory() as db:
        db.add(user)
        await db.commit()

    async def override_db():
        async with factory() as db:
            yield db

    async def override_user():
        return user

    fastapi_app.dependency_overrides[get_db] = override_db
    fastapi_app.dependency_overrides[get_current_user] = override_user
    monkeypatch.setattr(scan_jobs, "session_factory", factory)
    monkeypatch.setattr(settings, "ACTIVE_SCAN_API_KEY", "phase7-active-key")
    async with AsyncClient(transport=ASGITransport(app=fastapi_app), base_url="http://test") as client:
        yield client, factory, user
    fastapi_app.dependency_overrides.clear()
    await engine.dispose()
