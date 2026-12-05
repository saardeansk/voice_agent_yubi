# VoiceGuard AI — Deployment Guide

## Docker Compose Architecture

- **`backend` (`backend/Dockerfile`):** Python `3.12-slim` image running Uvicorn on port `8000` under non-root `appuser`. Mounts `./backend/data:/app/data` and sets `VOICEGUARD_DATABASE_PATH=/app/data/voiceguard.db`.
- **`frontend` (`frontend/Dockerfile`):** Multi-stage build (`node:20-alpine` `npm ci && npm run build` $\rightarrow$ `nginx:1.27-alpine` on port `80`, mapped to host `3000`). Proxies `/api/` and `/health` to `http://backend:8000`.
- **Health Dependencies:** `frontend` starts after `backend` reports healthy on `http://127.0.0.1:8000/health`.

## Commands

```powershell
# Validate compose config
docker compose config

# Build and start full stack (target < 3 minutes)
docker compose up --build

# Detached mode & status check
docker compose up --build -d
docker compose ps

# Restart & verify persistence
docker compose restart backend
docker compose down
```

## Production Scaling Notes

- For single-node SQLite WAL deployments, keep **1 Uvicorn worker process** (`--workers 1`, default) to avoid multi-process `SQLITE_BUSY` contention.
- For multi-node horizontal scaling, replace `AuditRepository` SQLite calls with PostgreSQL (`FOR UPDATE SKIP LOCKED` for `audit_jobs`) and externalize queue transport if throughput exceeds single-node disk IOPS.
