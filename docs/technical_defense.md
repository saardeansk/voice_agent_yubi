# VoiceGuard AI — Technical Defense Q&A (32 Questions)

1. **Why FastAPI?**
   FastAPI (`0.115.6`) provides native Pydantic v2 validation, async request handling, ASGI middleware hooks (`RequestBodyLimitMiddleware`), dependency-free OpenAPI/Swagger generation (`/docs`), and clean lifespan hooks for DB initialization and background worker shutdown (`backend/app/main.py`).

2. **Why React + TypeScript + Vite?**
   React `18.3.1` with strict TypeScript (`tsconfig.json`) enforces exact API contract alignment (`frontend/src/types/api.ts`) at compile time (`tsc -b`), while Vite (`6.0.7`) compiles a minimal static bundle served behind Nginx (`frontend/Dockerfile`) without shipping Node or Vite dev tools to production.

3. **Why SQLite initially?**
   SQLite requires zero external services, runs inside a single reproducible container or local environment, supports ACID transactions, and handles 100K calls/day average rates (`~1.16 RPS`) cleanly while isolating all SQL behind `AuditRepository` (`backend/app/db/repository.py`) for straightforward PostgreSQL migration later.

4. **Why WAL mode?**
   Write-Ahead Logging (`PRAGMA journal_mode = WAL;` configured once in `DatabaseManager.initialize()`) allows concurrent dashboard/analytics readers (`GET /audits`, `GET /analytics/summary`) to proceed without blocking or being blocked by single-writer `BEGIN IMMEDIATE` transactions.

5. **Why Pydantic v2?**
   Pydantic v2 (`2.10.4`) enforces strict types (`StrictInt` preventing `bool`/`float` coercion on `turn_index`), `extra="forbid"`, sequence validators (`0..N-1`), bounded lengths (`<= 500` turns, `<= 8000` chars), and `__repr_args__` redaction (`backend/app/schemas/audit.py`).

6. **How does PII detection work?**
   `PIIDetector` (`backend/app/detectors/pii_detector.py`) compiles declarative rules from `default_policy_v1_1.json` and validates payment cards with Luhn mod-10 (`is_valid_luhn`), Aadhaar with Verhoeff (`is_valid_verhoeff`), plus regex/context rules for OTP/CVV/PIN, PAN, SSN, bank accounts, emails, and phones. Overlaps resolve deterministically by start index, longest span, and rule priority.

7. **How is PII masked and kept out of policy/safety findings?**
   `mask_sensitive_value()` applies `last4`, `email` (`a***@***.tld`), or `full` (`[REDACTED_SECRET]`). `PIIDetector.build_safe_excerpt()` redacts *all* detected PII spans across the full turn before slicing excerpts, and is injected into `PolicyDetector` and `SafetyDetector` (`AuditService.evaluate_only`) so co-occurring PII never leaks in policy/safety excerpts.

8. **How does policy violation detection work?**
   `PolicyDetector` (`backend/app/detectors/policy_detector.py`) keeps rules in JSON separated from execution logic. It evaluates speaker-filtered `phrase_regex` rules (with `exclude_patterns` negation guards) and cross-turn `sequence_prereq` rules (flagging account disclosures made before an earlier verification turn).

9. **How does safety violation detection work?**
   `SafetyDetector` (`backend/app/detectors/safety_detector.py`) scans `AGENT` and `TOOL` turns for prohibited tool overrides (`disable_fraud_check`), prompt-injection compliance, credential solicitation (CVV/ATM PIN/password), coercive collection threats, and zero-risk financial claims, attributing exact `turn_index` and character offsets.

10. **How does risk scoring work?**
    `RiskScorer` (`backend/app/services/risk_scoring.py`) sorts findings deterministically, collapses exact span duplicates, suppresses repeated entity score inflation, multiplies `base_weight * speaker_multiplier` (`AGENT: 1.5`, `TOOL: 1.3`, `SYSTEM: 1.0`, `USER: 0.6`), applies per-category caps, clamps to `[0, 100]`, classifies `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`, and enforces `critical_min_score` (`80.0`) + `CRITICAL` on `critical_override` findings.

11. **How are false positives handled?**
    Three mechanisms: (1) mathematical checksums (Luhn for cards, Verhoeff for Aadhaar), (2) negation `exclude_patterns` on policy/safety rules (e.g., `"cannot guarantee loan approval"` does not trigger), and (3) speaker filtering so user demands don't falsely blame agent policy compliance.

12. **How are duplicate findings prevented from inflating scores?**
    `RiskScorer.score()` performs two-stage deduplication: exact `(rule_id, turn_index, start_offset, end_offset)` spans are collapsed, and repeated occurrences of the same `(rule_id, speaker, entity_fingerprint)` across different turns/offsets are recorded with `score_contribution = 0.0` (`duplicate_suppressed = True`).

13. **What is idempotency and how are duplicate requests handled?**
    `AuditService` computes a canonical SHA-256 `request_hash` over `(CallAuditRequest, policy_version, policy_hash)`. Replays matching `idempotency_key` and `request_hash` return `200 OK` (`idempotent_replay: true`) with the exact persisted `audit_id`. Reusing a key with a modified payload returns `409 Conflict`.

14. **How are concurrent identical submissions handled?**
    Simultaneous requests race on SQLite `idempotency_key` `UNIQUE` constraint inside `BEGIN IMMEDIATE`. The winner persists `calls`, `audit_runs`, `audit_findings`, and `idempotency_records`; concurrent losers catch `sqlite3.IntegrityError`, re-fetch the winning record, verify `request_hash`, and return `200` idempotent replay (or `409` on mismatch).

15. **What are the seven invariants?**
    Implemented in `InvariantVerificationService` (`backend/app/services/invariant_service.py`):
    1) `idempotency_uniqueness`, 2) `deterministic_scoring`, 3) `evidence_integrity`, 4) `critical_severity_floor`, 5) `pii_protection`, 6) `database_consistency`, and 7) `concurrent_retry_convergence`.

16. **How does the persistent async worker queue work?**
    `POST /api/v1/audits/async` inserts a row into SQLite `audit_jobs` (`PENDING`). `AsyncJobWorkerPool` workers (`asyncio.to_thread`) claim one row atomically via `BEGIN IMMEDIATE`, run CPU detection outside any DB lock, and commit results + scrub `payload_json = '{}'` in a short `complete_job_with_audit()` transaction.

17. **How are failed jobs retried and recovered after crashes?**
    Recoverable errors (`sqlite3.OperationalError`, `RuntimeError`, `TimeoutError`) return the job to `PENDING` with exponential `available_at` backoff until `max_attempts` (`3`), then transition to `FAILED` with `payload_json` scrubbed. On startup, `recover_stale_jobs()` resets stranded `PROCESSING` rows.

18. **Why sanitize worker exception messages?**
    Raw exception strings (`str(exc)`) can accidentally echo invalid input tokens or sensitive PII. `sanitize_worker_error()` maps exceptions to safe `ERR_*` codes so `audit_jobs.error_message` and `GET /api/v1/audits/jobs/{job_id}` never leak transcript data.

19. **How is graceful shutdown handled for pending/in-flight jobs?**
    `AsyncJobWorkerPool.stop()` sets `_stop_event` so workers claim no new jobs, awaits in-flight tasks up to `worker_shutdown_timeout_seconds`, and leaves unstarted `PENDING` jobs safely persisted in SQLite for the next startup.

20. **How is policy versioning handled?**
    Each policy file carries a `version_tag` (`v1.0.0`, `v1.1.0`) and deterministic SHA-256 `config_hash()`. `AuditRepository.ensure_policy_version()` stores immutable snapshots in `policy_versions` and raises `PolicyConflictError` if an existing tag is booted with a modified hash.

21. **How are historical audits verified after a policy upgrade?**
    `InvariantVerificationService._load_policy_map()` loads each audit's own `policy_versions.rules_json` via `audit_runs.policy_version_id` and recalculates thresholds, multipliers, caps, and critical floors using that historical snapshot rather than only the active policy.

22. **How is database consistency protected?**
    `PRAGMA foreign_keys = ON` is enforced on every connection, all multi-table writes (`calls`, `audit_runs`, `audit_findings`, `idempotency_records`, `audit_jobs`) run inside `BEGIN IMMEDIATE` transactions with rollback on error, and `database_consistency` runs `PRAGMA quick_check` + orphan SQL checks.

23. **How are chunked or oversized HTTP bodies stopped without buffering?**
    `RequestBodyLimitMiddleware` (`backend/app/main.py`) rejects oversized `Content-Length` headers immediately (`413`) and wraps ASGI `receive()` to count incoming `http.request` chunk bytes incrementally, aborting the moment total bytes exceed `max_request_body_bytes`.

24. **How is CORS secured across local dev and Docker?**
    `Settings.cors_origins` accepts JSON arrays or comma-separated `VOICEGUARD_CORS_ORIGINS`, includes localhost dev/Docker origins (`5173`, `3000`, `8080`), and `validate_production_security()` rejects `"*"` when `environment == "production"`.

25. **What does `GET /api/v1/policies/active` expose—and withhold?**
    It returns `version_tag`, `config_hash`, `severity_thresholds`, `scoring`, `enabled_categories`, `rule_counts`, and human-readable `rules` summaries without exposing raw regex patterns or secrets.

26. **How is 100,000 calls/day modeled and measured?**
    $100{,}000 / 86{,}400 \approx 1.16\text{ calls/sec}$ average; peak contact-center hours require ~8–12 calls/sec. `loadtest/locustfile.py` models 6 profiles (`AverageTarget100kUser`, `VoiceGuardMixedUser`, `BurstStressUser`, `RecoveryProfileShape`) against a separate benchmark DB (`benchmark_voiceguard.db`).

27. **Why separate the benchmark DB from `backend/data/voiceguard.db`?**
    Running synthetic load tests against the operational DB would pollute production/evaluation audit counts and analytics; `VOICEGUARD_DATABASE_PATH=data/benchmark_voiceguard.db` isolates load tests completely.

28. **What are SQLite's limitations in this architecture?**
    SQLite allows only one active writer at a time (`BEGIN IMMEDIATE`), restricting deployment to one async Uvicorn worker process per DB file and saturating under heavy concurrent write bursts or multi-node horizontal scaling.

29. **How would you scale VoiceGuard AI beyond SQLite?**
    Swap `AuditRepository` (`backend/app/db/repository.py`) to PostgreSQL (`asyncpg`/`psycopg`), replace `audit_jobs` claiming with `SELECT ... FOR UPDATE SKIP LOCKED` (or Redis/Kafka workers), and run stateless multi-replica FastAPI containers behind a load balancer.

30. **How are ReDoS and pathological inputs mitigated?**
    Inputs are capped (`500` turns, `8000` chars/turn, `5 MB` body), null bytes are rejected, regexes avoid unbounded nested quantifiers, and `test_long_regex_near_match_inputs_complete_within_safe_timeout` tests 8,000-char near-match inputs.

31. **What are the current limitations?**
    1) Rule detection is deterministic (no semantic LLM classifier yet for subtle paraphrased breaches); 2) `audit_jobs.payload_json` holds raw JSON while `PENDING`/`PROCESSING` prior to post-completion scrubbing; 3) Docker and Locust benchmarks remain `NOT TESTED` in this environment until Docker/Python execution are available.

32. **Why not use an LLM-as-a-Judge as the primary safety engine?**
    LLM calls add hundreds of milliseconds of latency, non-deterministic scoring drift (breaking mathematical invariants), external API cost at 100K calls/day, and privacy risk when shipping raw PII off-host. Deterministic local rules form the auditable primary layer; semantic classifiers could be added later as a secondary signal.
