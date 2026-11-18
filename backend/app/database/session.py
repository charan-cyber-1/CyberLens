from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession

from app.database.database import AsyncSessionLocal


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    FastAPI dependency that yields a database session for the duration
    of a single request, and guarantees rollback + close on error/exit.
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
