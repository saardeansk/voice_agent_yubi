# VoiceGuard AI — Technical Submission
Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

Candidate Name: Sathishkumar S

Institution & Roll Identifier: Madras Institute of Technology, Chennai | 2023503306

GitHub Repository Link: https://github.com/saardeansk/voice_agent_yubi

Target Commit Hash: b19ace2a5ba710da4cb1262fa676c35dca5ca0e2

## 1. Problem Definition
Autonomous voice agents in regulated financial workflows handle sensitive customer data and make binding operational statements. Without continuous post-call and asynchronous auditing, agents risk leaking PII, skipping KYC checks, making unauthorized loan or fee guarantees, or complying with prompt injections. VoiceGuard AI addresses Problem 4 by providing deterministic safety auditing, explainable risk scoring, idempotent persistence, and automated invariant verification scaled toward 100,000 calls/day.

## 2. Solution and Use Case
VoiceGuard AI audits multi-turn transcripts (`USER`, `AGENT`, `SYSTEM`, `TOOL`) through a FastAPI backend and React TypeScript console. Enterprise compliance teams submit completed or queued calls, review redacted evidence snippets, monitor queue health, and verify mathematical and privacy invariants across policy upgrades.

## 3. User Interface
The React + Vite + TypeScript dark security console provides five operational views backed strictly by live REST endpoints:
- **Dashboard Overview:** Total audits, flagged rate, severity distribution, category counts, queue status, and recent calls.
- **Transcript Audit:** Multi-turn submission form rendering risk score, severity, masked evidence, and per-rule score contributions.
- **Audit History:** Searchable, severity-filterable table with detailed finding drill-down.
- **Async Audit Jobs:** Background submission (`202 Accepted`) polling `PENDING`/`PROCESSING` jobs until terminal completion.
- **Invariant Checks:** On-demand execution and historical audit trail of all seven system invariants.

## 4. Architecture, Mathematics and Algorithms
- **PII Detection (`pii_detector.py`):** Matches payment cards (Luhn mod-10 checksum), Aadhaar (Verhoeff checksum), PAN, SSN, OTP/CVV/PIN, bank accounts, emails, and phones. Overlapping spans resolve deterministically by start offset, longest match, and rule priority. `build_safe_excerpt()` redacts all spans in a turn before slicing excerpts shared with downstream detectors.
- **Policy & Safety Detection (`policy_detector.py`, `safety_detector.py`):** Evaluates versioned JSON rules (`default_policy_v1.json`, `default_policy_v1_1.json`) supporting speaker-scoped regexes, negation exclusions, and cross-turn `sequence_prereq` ordering (detecting disclosures made before KYC turns).
- **Risk Scoring (`risk_scoring.py`):** Deterministic `[0, 100]` formula:
  1. Collapse exact `(rule_id, turn_index, start_offset, end_offset)` duplicates.
  2. Suppress score inflation for repeated `(rule_id, speaker, entity_fingerprint)` occurrences (`score_contribution = 0.0`).
  3. Sum `min(category_cap, base_weight * speaker_multiplier)` across categories (`AGENT: 1.5`, `TOOL: 1.3`, `SYSTEM: 1.0`, `USER: 0.6`) clamped to `100.0`.
  4. Map to `LOW` (`<25`), `MEDIUM` (`25–49.99`), `HIGH` (`50–79.99`), `CRITICAL` (`>=80`). Any `critical_override` finding enforces `CRITICAL` and `score >= 80.0`.
- **Policy Versioning:** Policies are hashed canonically (`SHA-256`) and stored immutably in `policy_versions`. Rule updates require incrementing `version_tag`; conflicting hashes for an existing tag fail startup (`PolicyConflictError`).

## 5. Invariants, Concurrency and Edge Cases
- **Idempotency & Atomicity:** Canonical SHA-256 request hashes prevent duplicate audits (`200` replay, `409` payload conflict). Writes commit atomically inside SQLite `BEGIN IMMEDIATE` transactions with `WAL`, `foreign_keys = ON`, and `busy_timeout = 5000ms`.
- **Async Queue & Retries (`job_queue.py`):** Persistent `audit_jobs` supports atomic claiming, CPU evaluation outside DB locks, exponential retry backoff on transient errors, sanitized error codes (`ERR_*`), crash recovery on startup, graceful shutdown, and payload scrubbing (`'{}'`) upon completion/failure.
- **Seven Runtime Invariants (`invariant_service.py`):** Verifies `idempotency_uniqueness`, `deterministic_scoring` (using each audit's historical `policy_versions.rules_json`), `evidence_integrity`, `critical_severity_floor`, `pii_protection`, `database_consistency`, and `concurrent_retry_convergence`.
- **Edge-Case Hardening:** Enforces `1–500` turns, `1–8000` chars/turn, ASGI chunked/Content-Length body size limits (`413`), non-wildcard production CORS, and zero raw transcript logging.

## 6. Measured Benchmarks
The 100,000 calls/day baseline equals $\approx 1.16\text{ RPS}$ 24h average ($\approx 8\text{–}12\text{ RPS}$ peak). Six Locust profiles (`AverageTarget100kUser`, `VoiceGuardMixedUser`, `BurstStressUser`, `RecoveryProfileShape`) are implemented in `loadtest/locustfile.py` targeting an isolated benchmark DB. Live Locust benchmarks and Docker builds remain **NOT TESTED** in this environment (Docker is absent and Python terminal execution requires approval); no unmeasured numbers are claimed.

## 7. Trade-offs and Scalability
Deterministic regex/checksum rules provide sub-millisecond reproducibility without external LLM latency, at the cost of missing heavily paraphrased breaches. SQLite WAL simplifies single-node deployment and preserves zero-ops reproducibility, but single-writer locking constrains multi-process scaling; isolating SQL behind `AuditRepository` enables future PostgreSQL + `SKIP LOCKED` migration without rewriting domain services.

## 8. AI Assistance Audit Log
- **Tool Used:** Google Antigravity IDE coding agent.
- **How It Assisted:** Modular FastAPI/React implementation, Pydantic schema design, invariant/concurrency test authoring, Docker/Nginx/Locust scaffolding, and documentation structuring.
- **Genuine AI Error & Correction:** During Phase 2, an initial `PII_PHONE` regex missed `+91 98765 43210` (5+5 format), and modifying `default_policy_v1.json` in place without incrementing `version_tag` later caused `PolicyConflictError` against `backend/data/voiceguard.db`. Additionally, `apiClient.ts` initially fell back to `http://127.0.0.1:8000` when `VITE_API_BASE_URL=""` for Nginx proxying. Both were corrected by restoring `v1.0.0`, introducing `v1.1.0` with cross-version invariant verification, and updating `apiClient.ts` to handle `"/"` as relative origin.
