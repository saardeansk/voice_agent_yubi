# VoiceGuard AI Performance & Load Testing Report

## 1. 100,000 Calls/Day Traffic Model

* **24-Hour Average Rate:**
  $$\frac{100{,}000\text{ calls}}{86{,}400\text{ s}} \approx 1.1574\text{ calls/sec}$$
* **Average vs. Peak Concurrency:**
  Real-world voice contact centers do not distribute traffic uniformly over 24 hours. Assuming 80% of daily call volume arrives within an 8–10 hour business window with a $3\times$–$5\times$ short-term burst factor, realistic peak sustained ingestion demand is **$\approx 8\text{–}12\text{ calls/sec}$** (and burst stress profiles test $30\text{–}60$ concurrent users).

---

## 2. Benchmark Profiles Defined (`loadtest/locustfile.py`)

| Profile | User Class / Shape | Target Behavior | Status |
| :--- | :--- | :--- | :--- |
| **Average Target** | `AverageTarget100kUser` (`1` user, `constant_pacing`) | $\approx 1.16\text{ RPS}$ (100K/day average) | **NOT TESTED** |
| **Baseline** | `VoiceGuardMixedUser` (`5` users) | Mixed sync, async+poll, history, analytics, per-audit invariants | **NOT TESTED** |
| **Higher Concurrency** | `VoiceGuardMixedUser` (`15` users) | Realistic peak business-hour concurrent traffic | **NOT TESTED** |
| **Burst** | `BurstStressUser` (`30` users, `0.01–0.05s` wait) | Sudden spike handling and SQLite lock contention check | **NOT TESTED** |
| **Stress** | `BurstStressUser` (`60` users, `0.01–0.05s` wait) | Saturation / tail-latency ceiling discovery | **NOT TESTED** |
| **Recovery** | `RecoveryProfileShape` (`5 -> 30 -> 3` users) | Verifies latency & queue depth recover after burst | **NOT TESTED** |

---

## 3. Measured Results

> **Verification Notice:** Live Locust benchmarks have **not yet been executed** because `loadtest/.venv` / Locust installation and Python execution require terminal approval in this environment and Docker is not installed. **Zero benchmark numbers are fabricated below.**

| Metric | Average Target | Baseline | High Concurrency | Burst | Stress | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Requests/sec (RPS) | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| Total / Successful / Failed | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| Error % | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| Median / p90 / p95 / p99 / Max (ms) | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| Async Job Completion Time (ms) | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| Queue Waiting Time (ms) | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| CPU / Memory / DB Contention | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |

Therefore, **100,000 calls/day capacity is NOT YET PROVEN empirically** until the Locust CSV runs below are executed and recorded.

---

## 4. Exact PowerShell Commands to Execute & Export CSVs

Run from `c:\Users\lionk\OneDrive\Desktop\yubi_assignment`:

```powershell
# Terminal 1: Isolated benchmark backend
$env:VOICEGUARD_DATABASE_PATH="data/benchmark_voiceguard.db"
$env:VOICEGUARD_LOG_LEVEL="WARNING"
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```powershell
# Terminal 2: Smoke + Baseline + Peak + Burst + Stress + Recovery (CSV exports)
New-Item -ItemType Directory -Force -Path reports\csv | Out-Null

# Smoke check (15s)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py AverageTarget100kUser --headless -u 1 -r 1 -t 15s --host http://127.0.0.1:8000 --csv reports\csv\smoke

# Average 100K/day target (60s)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py AverageTarget100kUser --headless -u 1 -r 1 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\avg_target

# Baseline (5 users, 60s)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py VoiceGuardMixedUser --headless -u 5 -r 5 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\baseline

# Higher concurrency (15 users, 60s)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py VoiceGuardMixedUser --headless -u 15 -r 5 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\high_concurrency

# Burst & Stress (30 & 60 users, 60s each)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py BurstStressUser --headless -u 30 -r 10 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\burst
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py BurstStressUser --headless -u 60 -r 15 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\stress

# Recovery (step-down shape, 80s)
$env:LOCUST_SHAPE="recovery"
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py VoiceGuardMixedUser --headless --host http://127.0.0.1:8000 --csv reports\csv\recovery
Remove-Item Env:LOCUST_SHAPE
```

---

## 5. SQLite Bottleneck Analysis & PostgreSQL Migration Criteria

### Why SQLite Is Appropriate Initially
* Zero external infrastructure, single-file reproducibility, and deterministic `BEGIN IMMEDIATE` serialization.
* In WAL mode, concurrent readers (`GET /audits`, `GET /analytics/summary`, `GET /invariants/results`) do not block the single writer, and CPU rule detection runs **outside** transactions.

### Where SQLite Saturates
1. **Single-Writer Lock (`BEGIN IMMEDIATE`):** Only one write transaction commits at a time. Multi-process scaling (`uvicorn --workers 4`) against one SQLite file triggers `SQLITE_BUSY` lock contention.
2. **Async Queue Polling + Completion:** Each async job performs two short write transactions (`claim_next_job` + `complete_job_with_audit`) on top of synchronous `/audits` writes.
3. **Full-DB Invariant Sweeps (`POST /api/v1/invariants/verify` without `audit_id`):** Scanning all rows in `audit_findings` with `PIIDetector` scales linearly ($O(N)$) with cumulative database history.

### When to Migrate to PostgreSQL
Migrate `AuditRepository` ([repository.py](file:///c:/Users/lionk/OneDrive/Desktop/yubi_assignment/backend/app/db/repository.py)) to **PostgreSQL** (with `SELECT ... FOR UPDATE SKIP LOCKED` for `audit_jobs` or a dedicated Redis/Kafka queue) when:
* Multi-node horizontal API scaling is required (`> 1` Uvicorn container/process), **or**
* Measured p95 write latency or `SQLITE_BUSY` error rates exceed SLA under peak burst tests (`> 25–50+ RPS` sustained).
