# VoiceGuard AI — Security & Privacy Architecture

## 1. PII Protection & Redaction Boundary

- **In-Memory Detection & Masking (`backend/app/detectors/pii_detector.py`):**
  - Payment cards (Luhn-validated), Aadhaar (Verhoeff-validated), PAN, SSN, OTP/CVV/PIN, bank accounts, emails, and phone numbers are masked immediately (`last4`, `email`, or `full` `[REDACTED_SECRET]`).
  - `PIIDetector.build_safe_excerpt()` redacts *all* PII spans across the full turn before slicing contextual excerpts, and is passed to `PolicyDetector` and `SafetyDetector` so co-occurring PII never leaks inside policy/safety findings.
- **No Transcript Logging (`backend/app/logging_config.py`, `backend/app/schemas/audit.py`):**
  - `TranscriptTurn` and `CallAuditRequest` override `__repr_args__` to redact `text`, `transcript`, and `metadata`.
  - `sanitize_validation_errors()` strips raw `input` values before returning `422` validation responses or logging warnings.
  - `JsonLogFormatter` redacts sensitive extra keys (`transcript`, `text`, `metadata`).

## 2. Asynchronous Job & Error Hardening

- `audit_jobs.payload_json` stores queued transcripts only while `PENDING` or `PROCESSING`, and is atomically scrubbed to `'{}'` on `COMPLETED` or terminal `FAILED` (`repository.py`).
- `sanitize_worker_error()` (`job_queue.py`) converts unexpected worker exceptions into fixed `ERR_*` codes so raw exception messages cannot expose sensitive turn text in `audit_jobs.error_message` or `GET /api/v1/audits/jobs/{job_id}`.

## 3. Transport, Input & Database Controls

- **Parameterized SQL:** All queries in `repository.py` and `invariant_service.py` use `?` placeholders.
- **Body Size Guard:** `RequestBodyLimitMiddleware` enforces `VOICEGUARD_MAX_REQUEST_BODY_BYTES` (`5 MB` default) on both `Content-Length` headers and chunked/streaming bodies without unbounded buffering.
- **CORS Hardening:** `Settings.validate_production_security()` rejects wildcard `*` in `VOICEGUARD_CORS_ORIGINS` when `environment == "production"`.
- **Container Hardening:** `backend/Dockerfile` executes Uvicorn under non-root `appuser` and excludes `.venv/`, tests, and `.env` files via `.dockerignore`.
