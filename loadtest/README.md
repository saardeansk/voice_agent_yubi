# VoiceGuard AI Load Testing (Locust)

Simulates workloads up to and beyond **100,000 calls/day** ($\approx 1.16\text{ RPS}$ 24h average; $\approx 8\text{–}12\text{ RPS}$ peak business-hour burst) against an **isolated benchmark database**.

## Safety Rule

**NEVER** target `backend/data/voiceguard.db`. Always start the backend with `VOICEGUARD_DATABASE_PATH=data/benchmark_voiceguard.db` (or a temporary file).

## Setup

```powershell
py -3.12 -m venv loadtest\.venv
loadtest\.venv\Scripts\python.exe -m pip install -r loadtest\requirements.txt
```

## Benchmark Profiles

1. **Start Backend on Isolated Benchmark DB (Terminal 1):**

```powershell
$env:VOICEGUARD_DATABASE_PATH="data/benchmark_voiceguard.db"
$env:VOICEGUARD_LOG_LEVEL="WARNING"
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

2. **Run Headless Locust Profiles + Export CSVs (Terminal 2):**

```powershell
# Average 100K/day target (~1.16 RPS)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py AverageTarget100kUser --headless -u 1 -r 1 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\avg_target

# Baseline (5 users)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py VoiceGuardMixedUser --headless -u 5 -r 5 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\baseline

# Higher Concurrency (15 users)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py VoiceGuardMixedUser --headless -u 15 -r 5 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\high_concurrency

# Burst & Stress (30 / 60 users)
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py BurstStressUser --headless -u 30 -r 10 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\burst
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py BurstStressUser --headless -u 60 -r 15 -t 60s --host http://127.0.0.1:8000 --csv reports\csv\stress

# Recovery Shape (Burst -> Cool-down)
$env:LOCUST_SHAPE="recovery"
loadtest\.venv\Scripts\locust.exe -f loadtest\locustfile.py VoiceGuardMixedUser --headless --host http://127.0.0.1:8000 --csv reports\csv\recovery
Remove-Item Env:LOCUST_SHAPE
```
