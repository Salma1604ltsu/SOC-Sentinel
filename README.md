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
