# CyberLens Backend

## Phase 7 API

Persisted dashboard APIs use JWT bearer authentication and return only scans owned by the authenticated, active, verified user. `POST /api/auth/token` accepts form fields `username` and `password` for an operator-provisioned account and returns `{ "access_token": "…", "token_type": "bearer", "expires_in": 1800 }`. Set a random `JWT_SECRET_KEY` of at least 32 bytes and use an HS256/384/512 algorithm. The insecure example/default secret disables JWT operations.

- `POST /api/scans` starts a persisted passive or active scan and returns HTTP 202 with `{id,target,mode,status,progress,status_url}`. Active mode requires the authenticated user's JWT, operator enablement via `ACTIVE_SCAN_API_KEY`, and the exact public-host allowlist from Phase 6. The shared key remains server-side and is not sent by a browser.
- `GET /api/scans` returns `{items,total,offset,limit}` with `limit` 1–100 and bounded offset, optional `status`, `mode`, `target`, and sorting (`created_at`, `completed_at`, `target`, `status`; `asc`/`desc`).
- `GET /api/scans/{id}` returns metadata, raw scanner output, normalized analysis, and OWASP coverage. `GET /api/scans/{id}/status` returns status, progress, phase, timestamps, and safe error fields. `GET /api/scans/{id}/findings` returns paginated normalized findings; optional severity and A01–A10 filters are supported.
- `GET /api/dashboard/summary` returns total scans, scan status counts, the latest completed scan’s risk summary, and severity counts across the user’s history. `GET /api/dashboard/owasp` returns A01–A10 assessment counts and finding counts.
- `GET /api/reports/{id}?format=json` downloads the structured report; `format=html` downloads an escaped HTML report. Reports are limited to 5 MiB and are available after successful completion only.

The existing `POST /api/scan` and API-key-protected `POST /api/active-scan` remain stateless compatibility endpoints. Use `/api/scans` for persistent, user-owned history and reports. The accounts used by the token endpoint must be provisioned and verified by an operator; public registration is not included.

## Persistence and database

The application continues to use PostgreSQL/Supabase (`postgresql+asyncpg` at runtime; `postgresql+psycopg2` for Alembic). The SRS says MySQL 8.4/`asyncmy`; that documentation discrepancy remains, and this code follows the existing Supabase configuration. Phase 7 adds result, analysis, coverage, progress, and error columns to the existing `scans` table. Existing `analysis_results` rows store normalized finding summaries and evidence metadata. Apply migrations with Alembic after reviewing the generated SQL and backing up the database.

Tests use an in-memory SQLite database through dependency overrides; production does not fall back to local files or in-memory persistence. No live Supabase migration or connection was run as part of this work.

## Background processing limitation

Scans use FastAPI in-process background tasks and persist their status/results in PostgreSQL. The task is not a durable queue: a process termination during execution can leave a scan in `pending` or `running` until an operator handles it. Use a durable worker/queue before relying on automatic recovery across restarts or multi-instance scheduling.

## Phase 6 scan safety

Active scans require authentication and an exact operator-allowlisted public hostname. Passive and active HTTP/TLS requests pin connections to validated public DNS answers, reject mixed/private DNS answers, preserve the hostname for `Host`/SNI, and do not follow redirects. These controls remain in the shared scanner code.
