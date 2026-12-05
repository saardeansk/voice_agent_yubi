# VoiceGuard AI — API Reference (`/api/v1`)

Base URL (local): `http://127.0.0.1:8000` | Docker Nginx proxy: `http://localhost:3000` | Swagger UI: `/docs`

## Health

- **`GET /health` & `GET /api/v1/health`** — Returns `200` (`healthy`) or `503` (`degraded`) with `database.connected`, `journal_mode`, `foreign_keys_enabled`, `busy_timeout_ms`, and `schema_ready`.

## Audits

- **`POST /api/v1/audits`** (Optional header: `Idempotency-Key`)
  - Request: `CallAuditRequest` (`call_id`, `agent_id`, `started_at`, `ended_at`, `transcript[]`, `metadata`).
  - Responses: `201 Created` (new audit), `200 OK` (`idempotent_replay: true`), `409 Conflict` (key reused with different payload), `413 Payload Too Large`, `422 Unprocessable Entity`.
- **`GET /api/v1/audits?severity=&limit=20&offset=0`** — Paginated summary list (`total`, `items[]`).
- **`GET /api/v1/audits/{audit_id}`** — Full `AuditResponse` with redacted `findings[]` and `score_breakdown`.
- **`POST /api/v1/audits/async`** (Optional header: `Idempotency-Key`) — Persists job in `audit_jobs` and returns `202 Accepted` (`200` on replay, `409` on conflict) with `AuditJobResponse`.
- **`GET /api/v1/audits/jobs/{job_id}`** — Returns `job_id`, `call_id`, `status` (`PENDING` | `PROCESSING` | `COMPLETED` | `FAILED`), `attempt_count`, `max_attempts`, `audit_id`, and sanitized `error_message`.
- **`POST /api/v1/audits/batch`** — Accepts `{ "mode": "async" | "sync", "items": [{ "call": ..., "idempotency_key": ... }] }` (`1..50` items), returning per-item outcomes (`enqueued`, `completed`, `replayed`, `conflict`).

## Invariants

- **`POST /api/v1/invariants/verify`** — Optional body `{ "audit_id": "...", "invariants": [...] }`. Runs and persists the 7 invariant checks (`PASS` / `FAIL`).
- **`GET /api/v1/invariants/results?invariant_name=&status=&audit_id=&limit=50&offset=0`** — Lists persisted verification outcomes.
- **`GET /api/v1/invariants/results/{verification_id}`** — Retrieves a single verification record.

## Analytics & Policy

- **`GET /api/v1/analytics/summary?recent_limit=10`** — Returns `total_audits`, `flagged_calls`, `average_risk_score`, `average_processing_ms`, `findings_by_category`, `severity_distribution`, `job_queue_status`, and `recent_audits`.
- **`GET /api/v1/policies/active`** — Returns `version_tag`, `config_hash`, `severity_thresholds`, `scoring`, `enabled_categories`, `rule_counts`, and non-secret `rules` summaries.
