from pathlib import Path


def test_supabase_postgresql_configuration_is_consistent():
    root = Path(__file__).resolve().parents[1]
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    database_module = (root / "app" / "database" / "database.py").read_text(encoding="utf-8")
    alembic_env = (root / "alembic" / "env.py").read_text(encoding="utf-8")
    migration_sources = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (root / "alembic" / "versions").glob("*.py")
    )

    assert "postgresql+asyncpg://" in env_example
    assert "postgresql+psycopg2://" in env_example
    assert "mysql" not in env_example.lower()
    assert "settings.DATABASE_URL" in database_module
    assert 'connect_args={"statement_cache_size": 0, "prepared_statement_cache_size": 0}' in database_module
    assert "settings.DATABASE_URL_SYNC" in alembic_env
    assert "mysql" not in migration_sources.lower()
    assert "postgresql" in migration_sources.lower()
