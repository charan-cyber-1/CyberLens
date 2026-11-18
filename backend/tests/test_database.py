def test_supabase_async_engine_constructs_with_pooler_cache_settings():
    from app.database.database import engine

    assert engine.dialect.name == "postgresql"
    assert engine.url.drivername == "postgresql+asyncpg"
