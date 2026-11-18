from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # --- App ---
    PROJECT_NAME: str
    VERSION: str
    DEBUG: bool

    # --- Database ---
    # Async driver, used by the running application:
    #   postgresql+asyncpg://USER:PASSWORD@HOST:PORT/DATABASE?ssl=require
    DATABASE_URL: str

    # Sync driver, used only by Alembic migrations:
    #   postgresql+psycopg2://USER:PASSWORD@HOST:PORT/DATABASE?sslmode=require
    DATABASE_URL_SYNC: str

    # --- Auth (used starting Phase 3) ---
    JWT_SECRET_KEY: str = "change-me-in-.env"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # --- CORS ---
    CORS_ORIGINS: str = "http://localhost:3000"

    # --- Active scanner authorization ---
    # Active scans fail closed unless this API key is set and supplied by the
    # caller. Generate a long random value and keep it server-side.
    ACTIVE_SCAN_API_KEY: str = ""
    # Exact comma-separated public hostnames explicitly in active scan scope.
    # Wildcards and all non-public IP ranges are rejected.
    ACTIVE_SCAN_AUTHORIZED_HOSTS: str = ""

    # --- Active scanner controls (Phase 5) ---
    # Hosts for which sensitive categories (A07, A10) may run. Operator-only;
    # without an entry here those categories are reported as scope_required.
    ACTIVE_SCAN_SENSITIVE_HOSTS: str = ""
    # Comma-separated check_ids switched off globally (operator kill switch).
    ACTIVE_SCAN_DISABLED_TESTS: str = ""

    # --- Request size protection ---
    MAX_REQUEST_BODY_SIZE: int = 5 * 1024 * 1024  # 5 MiB default limit

    # --- Rate Limiting ---
    RATE_LIMIT_LOGIN_MAX: int = 5
    RATE_LIMIT_LOGIN_WINDOW_SECONDS: int = 60

    RATE_LIMIT_SCAN_MAX: int = 10
    RATE_LIMIT_SCAN_WINDOW_SECONDS: int = 60

    RATE_LIMIT_ACTIVE_SCAN_MAX: int = 5
    RATE_LIMIT_ACTIVE_SCAN_WINDOW_SECONDS: int = 60

    RATE_LIMIT_ANALYSIS_MAX: int = 20
    RATE_LIMIT_ANALYSIS_WINDOW_SECONDS: int = 60

    RATE_LIMIT_PERSISTED_SCAN_MAX: int = 10
    RATE_LIMIT_PERSISTED_SCAN_WINDOW_SECONDS: int = 60

    # --- Scan Concurrency Controls ---
    MAX_CONCURRENT_SCANS_PER_USER: int = 2
    MAX_CONCURRENT_SCANS_GLOBAL: int = 10

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
