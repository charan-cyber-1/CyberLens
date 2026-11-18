import os
import sys
from pathlib import Path

# Tests must not depend on a local (untracked) .env file.
for _k, _v in {
    "PROJECT_NAME": "CyberLens",
    "VERSION": "test",
    "DEBUG": "false",
    "DATABASE_URL": "postgresql+asyncpg://user:pass@localhost:5432/test",
    "DATABASE_URL_SYNC": "postgresql+psycopg2://user:pass@localhost:5432/test",
}.items():
    os.environ.setdefault(_k, _v)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
