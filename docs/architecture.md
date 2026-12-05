# VoiceGuard AI — System Architecture

## 1. Layered Modular Design

VoiceGuard AI separates transport, domain detection, risk scoring, invariant verification, queue orchestration, and SQLite persistence:

1. **API Layer (`backend/app/api/routes/`):**
   - `health.py`: Liveness and SQLite PRAGMA/schema verification (`/health`, `/api/v1/health`).
   - `audits.py`: Sync (`POST /api/v1/audits`), async (`POST /api/v1/audits/async`, `GET /api/v1/audits/jobs/{job_id}`), batch (`POST /api/v1/audits/batch`), listing (`GET /api/v1/audits`), and detail (`GET /api/v1/audits/{audit_id}`).
   - `invariants.py`: Verification triggers and historical query APIs.
   - `analytics.py`: Indexed SQL summary aggregations.
   - `policies.py`: Safe active policy metadata inspection.
2. **Middleware & Resilience (`backend/app/main.py`):**
   - `request_context_middleware`: Assigns/propagates `X-Request-ID`, times requests, and logs metadata without raw bodies.
   - `CORSMiddleware`: Configured via `VOICEGUARD_CORS_ORIGINS`; blocks wildcard `"*"` in `production`.
   - `RequestBodyLimitMiddleware`: Pure ASGI middleware enforcing `max_request_body_bytes` on both `Content-Length` and chunked/streaming bodies without unbounded buffering.
3. **Pure Detection & Scoring Core (`backend/app/detectors/`, `backend/app/services/risk_scoring.py`):**
   - Framework-agnostic modules evaluating `TranscriptTurn` sequences deterministically outside DB transactions.
4. **Services & Persistent Queue (`backend/app/services/`):**
   - `AuditService`: Canonical hashing, idempotency replay/conflict checks, detector coordination.
   - `JobQueueService` & `AsyncJobWorkerPool`: Persistent SQLite-backed worker pool with lease recovery, exponential retry backoff, graceful shutdown, and post-completion payload scrubbing.
   - `InvariantVerificationService`: Verifies all 7 invariants using historical `policy_versions.rules_json`.
5. **SQLite Persistence (`backend/app/db/`):**
   - `DatabaseManager` enables `PRAGMA journal_mode = WAL;` once on `initialize()`, enforces `foreign_keys = ON`, `busy_timeout = 5000ms`, and `synchronous = NORMAL` per connection, and uses `BEGIN IMMEDIATE` for atomic writes.
   - `AuditRepository` encapsulates all parameterized SQL queries across 7 tables (`policy_versions`, `calls`, `audit_runs`, `audit_findings`, `idempotency_records`, `invariant_verifications`, `audit_jobs`).

## 2. Execution Flow

1. Request enters ASGI stack (`X-Request-ID` $\rightarrow$ CORS $\rightarrow$ `RequestBodyLimitMiddleware`).
2. Pydantic v2 validates `CallAuditRequest` (`1..500` sequential turns, `1..8000` chars, strict `SpeakerRole`, `ended_at >= started_at`).
3. `AuditService` computes canonical `request_hash` and checks `idempotency_records`. Replays return `200`; payload mismatches return `409`.
4. Outside any DB lock, `PIIDetector`, `PolicyDetector`, and `SafetyDetector` evaluate turns and redact excerpts via `PIIDetector.build_safe_excerpt()`.
5. `RiskScorer` deduplicates exact spans and repeat entities, applies speaker multipliers and category caps, enforces critical floors, and builds `score_breakdown`.
6. `AuditRepository` commits `calls`, `audit_runs`, `audit_findings`, and `idempotency_records` in one atomic `BEGIN IMMEDIATE` transaction.
