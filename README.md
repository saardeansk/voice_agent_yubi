# VoiceGuard AI — AI Voice Agent Safety & Invariant Verification

**Yubi Engineering Campus Challenge — Problem 4**

VoiceGuard AI is an automated safety auditing, policy compliance, and invariant verification platform for autonomous enterprise voice agents operating toward a target scale of **100,000 calls per day**.

---

## Problem Statement & Motivation

Autonomous voice agents in financial and enterprise workflows handle sensitive customer identifiers (payment cards, Aadhaar, PAN, SSN, OTPs, emails, phone numbers) while making real-time commitments. Unchecked hallucinations, unauthorized loan/fee promises, skipped KYC verification, or echoed credentials create severe regulatory and financial risk. VoiceGuard AI continuously audits voice-agent transcripts with deterministic rules, speaker attribution, explainable scoring, strict PII redaction, and mathematical invariant checks.

## Proposed Solution & Main Features

- **Strict Transcript Ingestion & Validation:** Enforces sequential zero-indexed turns (`1–500`), speaker roles (`USER`, `AGENT`, `SYSTEM`, `TOOL`), `1–8000` character limits, null-byte rejection, and ASGI streaming/chunked body limits (`413 Payload Too Large`).
- **PII Detection & Redaction Boundary:** Detects payment cards (Luhn), Aadhaar (Verhoeff), PAN, SSN, OTP/CVV/PIN, bank accounts, emails, and phones; masks secrets in memory via `build_safe_excerpt()` before persistence across all detectors.
- **Configurable Policy & Safety Engines:** Versioned JSON policies (`v1.0.0`, `v1.1.0`) supporting speaker-scoped regexes, negation exclusions, and cross-turn `sequence_prereq` compliance (e.g., blocking account balance disclosures before identity verification).
- **Explainable Risk Scoring:** Bounded `[0, 100]` score with speaker multipliers, category caps, span/entity duplicate suppression, `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` bands, and hard critical floor overrides (`>= 80.0`).
- **Idempotency & Scalable Ingestion:** Canonical SHA-256 request hashing (`200` replay, `409` conflict), persistent SQLite-backed `audit_jobs` queue (`PENDING`, `PROCESSING`, `COMPLETED`, `FAILED`), retries with backoff, crash recovery, and batch ingestion.
- **7 Automated Runtime Invariants:** `POST /api/v1/invariants/verify` audits idempotency uniqueness, deterministic scoring, evidence integrity, critical severity floor, PII protection, DB consistency, and concurrency convergence against historical policy snapshots.
- **React + TypeScript Dashboard:** Five dark-themed security analytics views for overview metrics, sync audit submission, searchable history, async job polling, and invariant verification.

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend** | Python `3.12.7`, FastAPI `0.115.6`, Uvicorn `0.34.0`, Pydantic `2.10.4`, Pydantic Settings `2.7.1` |
| **Persistence** | SQLite (WAL mode, `foreign_keys = ON`, `busy_timeout = 5000ms`, `BEGIN IMMEDIATE`) |
| **Frontend** | React `18.3.1`, TypeScript `5.7.3`, Vite `6.0.7`, Nginx `1.27-alpine` |
| **Testing & Load** | Pytest `8.3.4`, HTTPX `0.28.1`, Locust `2.32.4`, `psutil==6.1.1` |
| **Containerization** | Docker, Docker Compose v2 |

---

## Architecture Overview

```mermaid
flowchart LR
    UI["React + Vite Dashboard (Nginx :3000)"] -->|"REST /api/v1"| API["FastAPI App (:8000)<br/>RequestBodyLimit + CORS + ReqID"]
    API -->|"Sync / Batch"| SVC["AuditService"]
    API -->|"Async Enqueue"| Q["JobQueueService + AsyncJobWorkerPool"]
    API -->|"Verify"| INV["InvariantVerificationService (I1-I7)"]
    API -->|"Summary"| ANA["AnalyticsService"]
    SVC --> DET["PIIDetector + PolicyDetector + SafetyDetector"]
    Q --> DET
    DET --> SCR["RiskScorer [0-100]"]
    SCR --> REPO["AuditRepository (BEGIN IMMEDIATE)"]
    REPO --> DB[("SQLite WAL<br/>voiceguard.db")]
    INV --> DB
    ANA --> DB
```

---

## Project Folder Structure

```text
yubi_assignment/
├── README.md
├── SUBMISSION.md
├── FINAL_SUBMISSION_CHECKLIST.md
├── docker-compose.yml
├── .env.example
├── .gitignore
├── .python-version
├── backend/
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── logging_config.py
│   │   ├── api/routes/          # health.py, audits.py, invariants.py, analytics.py, policies.py
│   │   ├── db/                  # database.py, schema.sql, repository.py
│   │   ├── detectors/           # models.py, pii_detector.py, policy_detector.py, safety_detector.py
│   │   ├── rules/               # loader.py, default_policy_v1.json, default_policy_v1_1.json
│   │   ├── schemas/             # audit.py, invariants.py, jobs.py, analytics.py
│   │   └── services/            # audit_service.py, risk_scoring.py, job_queue.py, invariant_service.py, analytics_service.py
│   └── tests/                   # 74 unit, integration, concurrency, invariant & adversarial tests
├── frontend/
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── nginx.conf
│   ├── package.json
│   ├── package-lock.json
│   └── src/                     # App.tsx, services/apiClient.ts, components/, pages/, styles/
├── loadtest/
│   ├── requirements.txt
│   ├── transcript_generator.py
│   ├── locustfile.py
│   └── README.md
├── reports/
│   ├── benchmark_environment.md
│   └── performance_report.md
└── docs/
    ├── architecture.md
    ├── security.md
    ├── api.md
    ├── testing.md
    ├── deployment.md
    ├── demo_script.md
    ├── demo_test_cases.md
    └── technical_defense.md
```

---

## Environment Configuration

Copy `.env.example` if overriding defaults. All backend variables use the `VOICEGUARD_` prefix:

- `VOICEGUARD_ENVIRONMENT`: `development` | `test` | `production`
- `VOICEGUARD_DATABASE_PATH`: Path to SQLite file (Docker: `/app/data/voiceguard.db`)
- `VOICEGUARD_SQLITE_BUSY_TIMEOUT_MS`: Default `5000`
- `VOICEGUARD_MAX_REQUEST_BODY_BYTES`: Default `5242880` (5 MB)
- `VOICEGUARD_WORKER_ENABLED`: `true` / `false`
- `VOICEGUARD_WORKER_CONCURRENCY`: Default `2`
- `VOICEGUARD_CORS_ORIGINS`: Comma-separated or JSON list (`*` rejected in `production`)
- `VITE_API_BASE_URL`: `http://127.0.0.1:8000` for local Vite dev; `/` for Docker Nginx proxy

---

## One-Command Docker Startup

Prerequisite: Docker Engine / Docker Desktop with Compose v2.

```powershell
docker compose up --build
```

- **Frontend Dashboard:** `http://localhost:3000`
- **Backend API & Health:** `http://localhost:8000` / `http://localhost:8000/health`
- **Swagger UI:** `http://localhost:8000/docs`
- **Active Policy API:** `http://localhost:8000/api/v1/policies/active`
- **Shutdown:** `docker compose down` (preserves `./backend/data/voiceguard.db`)

---

## Local Development Setup

### Backend (Python 3.12)

```powershell
py -3.12 -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Frontend (Node 20+ / React + Vite)

```powershell
Set-Location frontend
Copy-Item .env.example .env -ErrorAction SilentlyContinue
npm.cmd ci
npm.cmd run build
npm.cmd run dev
```

---

## API Endpoint Summary

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health`, `GET /api/v1/health` | Liveness, SQLite WAL/FK diagnostics, schema check |
| `POST /api/v1/audits` | Synchronous transcript audit (`201` new, `200` replay, `409` conflict) |
| `GET /api/v1/audits` | Paginated audit summaries with severity filter |
| `GET /api/v1/audits/{audit_id}` | Full redacted audit findings and score breakdown |
| `POST /api/v1/audits/async` | Enqueue persistent SQLite background audit (`202`) |
| `GET /api/v1/audits/jobs/{job_id}` | Poll async job status (`PENDING`, `PROCESSING`, `COMPLETED`, `FAILED`) |
| `POST /api/v1/audits/batch` | Batch audit ingestion (up to 50 items, `async` or `sync`) |
| `POST /api/v1/invariants/verify` | Execute all 7 runtime invariant checks |
| `GET /api/v1/invariants/results` | List historical invariant verification outcomes |
| `GET /api/v1/invariants/results/{verification_id}` | Retrieve a single verification record |
| `GET /api/v1/analytics/summary` | Aggregated counts, severity/category totals, queue status |
| `GET /api/v1/policies/active` | Active policy version, SHA-256 hash, scoring & rule summaries |

See [docs/api.md](file:///c:/Users/lionk/OneDrive/Desktop/yubi_assignment/docs/api.md) for request/response schemas.

---

## Testing & Load Testing Commands

### Automated Backend Tests & Frontend Build

```powershell
backend\.venv\Scripts\python.exe -m pytest -v backend\tests
npm.cmd --prefix frontend run build
```

### Locust Load Testing (Isolated Benchmark DB)

Never run load tests against `backend/data/voiceguard.db`. Start the backend with `VOICEGUARD_DATABASE_PATH=data/benchmark_voiceguard.db`, then run:

```powershell
py -3.12 -m venv loadtest\.venv
loadtest\.venv\Scripts\python.exe -m pip install -r loadtest\requirements.txt
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py AverageTarget100kUser --headless -u 1 -r 1 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\avg_target
```

See [loadtest/README.md](file:///c:/Users/lionk/OneDrive/Desktop/yubi_assignment/loadtest/README.md) and [reports/performance_report.md](file:///c:/Users/lionk/OneDrive/Desktop/yubi_assignment/reports/performance_report.md) for all six benchmark profiles.

---

## Performance Results

- **Target Math:** $100{,}000 / 86{,}400 \approx 1.16\text{ calls/sec}$ 24h average; realistic business-hour peak bursts $\approx 8\text{–}12\text{ calls/sec}$.
- **Current Benchmark Status:** **NOT TESTED** — Locust benchmarks and Docker startup timing have not yet been executed in this environment (Docker is not installed and Python terminal execution requires authorization). No fabricated metrics are reported.

---

## Security Measures, Limitations & Future Improvements

- **Security:** Redaction via `build_safe_excerpt()` before storage, zero raw transcript logging (`__repr_args__` + `sanitize_validation_errors`), sanitized worker error codes (`sanitize_worker_error`), ASGI streaming body size limits, non-root Docker user, and production CORS wildcard rejection.
- **Limitations:** Deterministic regex/checksum rules may miss heavily paraphrased semantic violations; `audit_jobs.payload_json` holds raw JSON temporarily while `PENDING`/`PROCESSING` before scrubbing to `'{}'` on completion/failure; SQLite serializes writes to one connection at a time.
- **Future Improvements:** PostgreSQL `AuditRepository` backend with `FOR UPDATE SKIP LOCKED`, encrypted-at-rest pending job payloads, and an optional secondary semantic classifier plug-in behind `RawFinding`.
