# CyberLens — Integrated Prototype

The React frontend now talks to the FastAPI backend. Scan history, scan details, findings, discovery results and reports are loaded from the backend and persisted through the existing Supabase PostgreSQL database. The frontend does not silently fall back to mock scan results.

## Run locally

### 1. Backend

From `backend/`:

1. Copy `.env.example` to `.env`.
2. Configure the Supabase PostgreSQL connection strings, JWT secret and CORS origin.
3. Provision an active, verified operator account in the existing database (the backend intentionally has no public registration endpoint).
4. Apply migrations and start FastAPI:

```bash
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Set `CORS_ORIGINS=http://localhost:3000`.

For **Full assessment** mode, also configure:
- `ACTIVE_SCAN_API_KEY` with a non-empty random secret.
- `ACTIVE_SCAN_AUTHORIZED_HOSTS` with exact hostnames you own or have written permission to test.
- `ACTIVE_SCAN_SENSITIVE_HOSTS` if you want the operator-approved sensitive checks enabled for those same hosts.

The active scan key stays on the backend and is not sent to the browser. Passive reconnaissance works without active-scan host authorization.

### 2. Frontend

From `frontend/`:

```bash
npm install
cp .env.example .env
npm run dev
```

The Vite development server runs on port `3000` and proxies `/api` to `http://127.0.0.1:8000`.

For a separate frontend/backend deployment, set `VITE_API_URL` to the backend API base URL (for example `https://your-api.example.com/api`) and add the frontend origin to backend `CORS_ORIGINS`.

## Demo workflow

1. Sign in with the operator account provisioned in Supabase.
2. Choose **Passive reconnaissance** or **Full assessment**.
3. Enter a domain you own or are authorized to assess.
4. Passive mode collects WHOIS, DNS, TLS, HTTP and passive OWASP results.
5. Full assessment runs passive reconnaissance first, then the backend's authorized active discovery and security checks.
6. View the overview, OWASP coverage, headers, TLS/DNS, WHOIS, findings, discovered endpoints/forms and scan history.
7. Download the backend-generated JSON or HTML report.

A full assessment can be rejected if its target hostname is not in `ACTIVE_SCAN_AUTHORIZED_HOSTS`. This is expected scope enforcement, not a frontend connection failure.
