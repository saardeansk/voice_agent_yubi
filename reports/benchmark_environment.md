# Benchmark Environment Specification

## Runtime Software Stack

- **Operating System:** Windows (`win32`)
- **Python Version:** `3.12.7` (pinned via `.python-version` and `backend/.venv`)
- **Backend Server:** FastAPI `0.115.6` + Uvicorn `0.34.0` (1 async worker process for SQLite WAL)
- **Database:** SQLite (WAL mode enabled at initialization, `foreign_keys = ON`, `busy_timeout = 5000ms`, `synchronous = NORMAL`, `BEGIN IMMEDIATE` write transactions)
- **Isolated Benchmark Database:** `backend/data/benchmark_voiceguard.db` (separate from `backend/data/voiceguard.db`)
- **Load Generator:** Locust `2.32.4` + `psutil==6.1.1` (`loadtest/requirements.txt`)
- **Container Runtime:** Docker / Docker Compose **not installed** in current execution environment (`CommandNotFoundException`)

## Hardware & Process Telemetry Status

| Metric | Status | Notes |
| :--- | :--- | :--- |
| CPU / RAM under load | **NOT TESTED** | Local benchmark execution blocked (Docker absent; Python/Locust installation not authorized in shell). |
| Isolated DB file size growth | **NOT TESTED** | Run `Get-Item backend\data\benchmark_voiceguard.db*` after executing Locust profiles. |

## Reproducible Setup Commands

```powershell
# 1. Create isolated loadtest virtualenv
py -3.12 -m venv loadtest\.venv
loadtest\.venv\Scripts\python.exe -m pip install -r loadtest\requirements.txt

# 2. Start backend against isolated benchmark DB (NEVER backend/data/voiceguard.db)
$env:VOICEGUARD_DATABASE_PATH="data/benchmark_voiceguard.db"
$env:VOICEGUARD_LOG_LEVEL="WARNING"
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
