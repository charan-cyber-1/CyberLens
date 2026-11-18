from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from app.core.config import settings

# Single shared async engine for the application.
# pool_pre_ping avoids handing out stale/dead connections after the server
# (or Supabase pooler) closes idle connections; pool_recycle keeps them fresh.
# Prepared-statement caching is disabled so the engine also works through
# Supabase's PgBouncer (transaction-mode) pooler.
engine: AsyncEngine = create_async_engine(
    settings.DATABASE_URL,
    # asyncpg's driver cache and SQLAlchemy's prepared-statement cache are
    # separate DBAPI connection options; disable both for transaction pooling.
    connect_args={"statement_cache_size": 0, "prepared_statement_cache_size": 0},
    echo=settings.DEBUG,
    pool_pre_ping=True,
    pool_recycle=3600,
    pool_size=10,
    max_overflow=20,
)

# Factory for AsyncSession instances. expire_on_commit=False so objects
# returned from a request remain usable after the session commits.
AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)
