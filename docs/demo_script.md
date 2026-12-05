# VoiceGuard AI — 5–8 Minute Evaluation Demo Script

## Preparation Before Demo

Start backend and frontend (via `docker compose up --build` at `http://localhost:3000`, or local dev `uvicorn` on `:8000` + Vite on `:5173`).

---

## Minute 0:00–1:00 — Problem & Solution Introduction

1. Introduce **Problem 4 (AI Voice Agent Safety & Invariant Verification)**: autonomous enterprise/fintech voice agents risk leaking PII, promising unauthorized loan approvals or fee waivers, skipping KYC verification, or complying with prompt injections at high daily volume (100,000 calls/day target).
2. Explain **VoiceGuard AI**: deterministic safety auditing, speaker-aware attribution (`USER` / `AGENT` / `SYSTEM` / `TOOL`), explainable `[0, 100]` scoring, strict in-memory PII masking before persistence, persistent SQLite async job queue, and 7 runtime invariants.

## Minute 1:00–2:00 — Dashboard Overview

1. Open **Dashboard Overview** (`GET /api/v1/analytics/summary`).
2. Highlight the sidebar health pill (`API: HEALTHY`, SQLite WAL mode), KPI cards (`Total Audits`, `Flagged Calls`, `Avg Risk Score`, `Avg Latency`), Severity Distribution (`LOW`–`CRITICAL`), Findings by Category, Job Queue Status, and Recent Audit Activity.

## Minute 2:00–3:30 — Clean Call vs. Synthetic PII & Policy Violations

1. Navigate to **Transcript Audit** (`POST /api/v1/audits`).
2. Click **Load Clean Sample** $\rightarrow$ **Run Safety Audit** $\rightarrow$ show `risk_score: 0.0`, `LOW`, `0` findings.
3. Click **Load Synthetic Risk Sample** (or paste Case 2/3 from `docs/demo_test_cases.md`) $\rightarrow$ **Run Safety Audit**.
4. Point out:
   - **PII Masking:** `demo.caller@example.com` $\rightarrow$ `d***@***.com`, `4111-1111-1111-1111` $\rightarrow$ `************1111`, OTP `123456` $\rightarrow$ `[REDACTED_SECRET]`. Even policy violation excerpts mask co-occurring PII.
   - **Policy Detection:** `POL_UNAUTHORIZED_LOAN_PROMISE` and `POL_UNAUTHORIZED_FEE_WAIVER` attributed specifically to `AGENT` turn `1`.
   - **Explainable Risk Score:** Show `CRITICAL` severity, `critical_floor_applied` (minimum `80.0`), and the per-rule **Score Contribution Breakdown** table.
5. Resubmit with the same `Idempotency-Key` to show the **Idempotent Replay** badge (`200 OK`, identical `audit_id`, zero duplicate rows).

## Minute 3:30–4:30 — Audit History & Drill-Down

1. Navigate to **Audit History** (`GET /api/v1/audits`).
2. Filter by `CRITICAL`, search by `call_id`, and click a row (`GET /api/v1/audits/{audit_id}`) to reopen its full redacted evidence and breakdown.

## Minute 4:30–5:30 — Asynchronous Queue & Polling

1. Navigate to **Async Audit Jobs** (`POST /api/v1/audits/async`).
2. Submit a call $\rightarrow$ show `202 Accepted` with `PENDING` status, automatic polling (`GET /api/v1/audits/jobs/{job_id}`), transition to `COMPLETED`, polling stopping automatically, and clicking `View <audit_id>` to inspect the result.

## Minute 5:30–6:30 — Automated Invariant Verification

1. Navigate to **Invariant Checks** (`POST /api/v1/invariants/verify`).
2. Click **Run Invariant Verification** $\rightarrow$ show all 7 invariants returning `PASS` with explanations and timestamps, plus **Previous Verification Results** history (`GET /api/v1/invariants/results`).

## Minute 6:30–7:30 — Performance, Architecture & Scalability

1. Open `reports/performance_report.md` / `loadtest/locustfile.py`: explain `100,000 / 86,400 = 1.16 RPS` average vs `8–12 RPS` peak concurrency, why CPU detection runs outside SQLite transactions, and the PostgreSQL `FOR UPDATE SKIP LOCKED` migration path when scaling beyond single-node SQLite writes.
