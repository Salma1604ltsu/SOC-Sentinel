# 🛡️ SOC Sentinel — Rule-Based Security Operations Center

SOC Sentinel is a portfolio-ready mini Security Operations Center (SOC) platform built with FastAPI, SQLite, SQLAlchemy, JWT authentication, a rule-based threat detection engine, and a responsive JavaScript dashboard.

## Features

- Secure login with JWT + PBKDF2-SHA256 password hashing
- Security event ingestion
- Rule-based brute-force, port-scan, suspicious-request and privilege-escalation detection
- Alert severity and status workflow
- Dashboard analytics
- Local IPv4 and IPv6 scope classification. This does not provide reputation data.
- API documentation via FastAPI/OpenAPI
- Docker + Docker Compose

## Quick start

### 1. Create a virtual environment

Windows PowerShell:
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

macOS/Linux:
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install dependencies
```bash
python -m pip install -r requirements.txt
```

### 3. Local configuration

Set SECRET_KEY to a unique private value in your process environment. DATABASE_URL defaults to local SQLite. Use synthetic data only. The bundled demo account makes this setup unsuitable for public access.

### 4. Start the API
```bash
uvicorn backend.app.main:app --reload
```

Open:
- Dashboard: http://127.0.0.1:8000
- API docs: http://127.0.0.1:8000/docs

Demo login:
- Email: `analyst@soc.local`
- Password: `ChangeMe123!`

The demo account is created automatically on first startup. Change it before any real deployment.

## Docker
```bash
docker compose up --build
```

## Implementation

The API, database models, detection rules and embedded dashboard live in `backend/app/main.py`. Submit synthetic events from the dashboard and compare alert status before and after triage. Check the API and local IP classification with `python -m pytest tests/test_scope.py` from the repository root.

## Security notes

This project is intended for learning and portfolio demonstration. The threat detector is deliberately defensive and analyzes supplied logs/events; it does not execute attacks. For production, use a managed secrets store, HTTPS, PostgreSQL, stronger account lifecycle controls, centralized logging, and a vetted LLM provider with appropriate data handling.

## License
MIT


## GitHub Pages frontend + hosted API

The static dashboard frontend lives in `frontend/` and is deployed to GitHub Pages by `.github/workflows/deploy-pages.yml` whenever frontend files change on `main`.

1. In GitHub, open **Settings → Pages** and set the build/deployment source to **GitHub Actions**.
2. Deploy the FastAPI backend separately using the included Dockerfile and `render.yaml` (or another ASGI host).
3. After the backend is live, edit `frontend/config.js` and set `window.SOC_API_BASE` to the backend's HTTPS origin, then commit the change.
4. The frontend uses that API origin for login, dashboard metrics, event ingestion, alerts and event history.

GitHub Pages hosts only static files; it does not run FastAPI or the database. Keep the backend URL public over HTTPS and configure backend CORS to allow your GitHub Pages origin before using the dashboard. Do not put secrets in `frontend/config.js`.


## Deploy the API on Railway

1. Create a Railway project and choose **Deploy from GitHub Repo**, then select `Salma1604ltsu/SOC-Sentinel`.
2. Railway will use the root `Dockerfile` and `railway.json`. Generate a public HTTPS domain for the service.
3. Set these service variables in Railway:
   - `SECRET_KEY`: a long, random secret (do not reuse the development default).
   - `ACCESS_TOKEN_EXPIRE_MINUTES`: `60`.
   - `DATABASE_URL`: use a Railway PostgreSQL database URL for persistent data; SQLite in the container is not durable across redeploys.
4. After the service is healthy, open `https://YOUR-RAILWAY-DOMAIN/health` and confirm it returns JSON with status `ok`.
5. Update `frontend/config.js` so `window.SOC_API_BASE` is the Railway HTTPS origin, without a trailing slash. Commit the change; GitHub Pages will redeploy automatically.

The frontend API client already uses `SOC_API_BASE` for login and authenticated API calls. The backend CORS allowlist includes the GitHub Pages origin.

**Demo account caution:** the repository seeds `analyst@soc.local` / `ChangeMe123!` for portfolio testing. Replace this demo-account behavior before using the service with real users or sensitive data.
