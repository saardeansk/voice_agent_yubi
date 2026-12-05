# VoiceGuard AI — Testing Guide

## Backend Test Suites (`backend/tests/`)

| Test File | Scope Covered |
| :--- | :--- |
| `test_health.py` | `/health`, `/api/v1/health`, SQLite WAL/FK PRAGMAs, `/docs`, `/openapi.json`, structured `404` |
| `test_schemas.py` | `CallAuditRequest` / `TranscriptTurn` strict validation, `500`-turn & `8000`-char limits, repr redaction, SQLite FK rollback |
| `test_pii_detector.py` | Email, phone (`+91 98765 43210`), Luhn card, Verhoeff Aadhaar, PAN, SSN, OTP/CVV, adjacent masking, custom rules |
| `test_policy_detector.py` | Unauthorized promises/waivers, KYC bypass, `sequence_prereq` ordering, negation exclusions, speaker attribution |
| `test_safety_detector.py` | Prohibited tool overrides, prompt injection compliance, credential solicitation, coercion, refusal exclusions |
| `test_risk_scoring.py` | Zero-finding baseline, exact severity thresholds, critical floor (`>= 80`), span & entity deduplication, order independence |
| `test_audit_service_and_api.py` | End-to-end sync audits, API/DB/log PII redaction, idempotency replay & `409` conflict, `422` sanitization, DB rollback |
| `test_invariants.py` | All 7 invariants passing on clean/flagged audits and failing under fault-injected DB corruption |
| `test_concurrency_and_queue.py` | Barrier-synchronized multi-thread convergence, job claim race, worker retries, crash recovery, shutdown/restart, batch API |
| `test_analytics.py` | SQL aggregations and severity-filtered audit listing |
| `test_policy_versioning.py` | First startup, same-policy restart, hash conflict (`PolicyConflictError`), `v1.0.0 -> v1.1.0` migration preserving history |
| `test_adversarial_and_security.py` | Chunked/Content-Length `413`, ReDoS near-match timing, co-occurrence PII masking, worker error sanitization, cross-version invariants, CORS, active policy API |

### Run Commands

```powershell
# Complete backend suite
backend\.venv\Scripts\python.exe -m pytest -v backend\tests

# Frontend TypeScript & Vite production build
npm.cmd --prefix frontend run build
```
