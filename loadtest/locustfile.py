"""Locust load-testing suite for VoiceGuard AI (100,000 calls/day simulation).

Reference rate:
    100,000 calls / 86,400 seconds ~= 1.1574 calls/sec (24-hour average).
    Contact-center peak (e.g., 80% calls in 8 hours with 3x burst) ~= 8-12 calls/sec.

IMPORTANT:
    Always point the backend server under test to a SEPARATE benchmark database
    (e.g. VOICEGUARD_DATABASE_PATH=data/benchmark_voiceguard.db), NEVER to
    backend/data/voiceguard.db.

Profiles via LOCUST_PROFILE or Locust CLI flags:
    - baseline:          2 users (~2-5 RPS)
    - average_target:    1-2 users, constant_pacing (~1.16 RPS = 100K/day avg)
    - high_concurrency:  15 users
    - burst:             30 users, minimal wait
    - stress:            60 users, minimal wait
    - recovery:          Step-down shape (Burst -> Cool-down baseline)
"""

import os
import random
import threading
import time
from typing import Any

from locust import HttpUser, LoadTestShape, between, constant_pacing, events, tag, task

from transcript_generator import build_synthetic_call

_COUNTER_LOCK = threading.Lock()
_SEQ_COUNTER = 0


def _next_seq() -> int:
    global _SEQ_COUNTER
    with _COUNTER_LOCK:
        _SEQ_COUNTER += 1
        return _SEQ_COUNTER


class VoiceGuardMixedUser(HttpUser):
    """Simulates realistic mixed traffic across sync, async+poll, history, analytics, and invariants."""

    wait_time = between(0.2, 0.8)

    def on_start(self) -> None:
        self.rng = random.Random(42 + _next_seq())
        self._last_idempotency_payload: tuple[str, dict[str, Any]] | None = None
        self._last_audit_id: str | None = None
        self._pending_jobs: list[tuple[str, float]] = []

    @tag("sync", "mixed")
    @task(6)
    def submit_sync_audit(self) -> None:
        seq = _next_seq()
        payload = build_synthetic_call(self.rng, seq)
        idem_key = f"locust-sync-{seq}"
        self._last_idempotency_payload = (idem_key, payload)
        with self.client.post(
            "/api/v1/audits",
            json=payload,
            headers={"Idempotency-Key": idem_key},
            name="POST /api/v1/audits",
            catch_response=True,
        ) as resp:
            if resp.status_code in (200, 201):
                self._last_audit_id = resp.json().get("audit_id")
                resp.success()
            else:
                resp.failure(f"Unexpected status {resp.status_code}")

    @tag("sync", "idempotency", "mixed")
    @task(1)
    def replay_idempotent_audit(self) -> None:
        if self._last_idempotency_payload is None:
            return
        idem_key, payload = self._last_idempotency_payload
        with self.client.post(
            "/api/v1/audits",
            json=payload,
            headers={"Idempotency-Key": idem_key},
            name="POST /api/v1/audits [replay]",
            catch_response=True,
        ) as resp:
            if resp.status_code == 200:
                resp.success()
            else:
                resp.failure(f"Expected 200 replay, got {resp.status_code}")

    @tag("async", "mixed")
    @task(3)
    def submit_async_audit_and_poll(self) -> None:
        seq = _next_seq()
        payload = build_synthetic_call(self.rng, seq)
        idem_key = f"locust-async-{seq}"
        submit_time = time.perf_counter()

        with self.client.post(
            "/api/v1/audits/async",
            json=payload,
            headers={"Idempotency-Key": idem_key},
            name="POST /api/v1/audits/async",
            catch_response=True,
        ) as resp:
            if resp.status_code not in (200, 202):
                resp.failure(f"Async enqueue failed: {resp.status_code}")
                return
            job_id = resp.json().get("job_id")
            if not job_id:
                resp.failure("Missing job_id in async response")
                return
            resp.success()

        # Poll job status until terminal COMPLETED or FAILED (bounded 10s wait).
        deadline = time.perf_counter() + 10.0
        while time.perf_counter() < deadline:
            with self.client.get(
                f"/api/v1/audits/jobs/{job_id}",
                name="GET /api/v1/audits/jobs/{job_id}",
                catch_response=True,
            ) as poll_resp:
                if poll_resp.status_code != 200:
                    poll_resp.failure(f"Poll status {poll_resp.status_code}")
                    return
                body = poll_resp.json()
                status_val = body.get("status")
                poll_resp.success()
                if status_val in ("COMPLETED", "FAILED"):
                    total_ms = (time.perf_counter() - submit_time) * 1000.0
                    events.request.fire(
                        request_type="ASYNC_E2E",
                        name="Async Job Completion Time",
                        response_time=total_ms,
                        response_length=0,
                        exception=None if status_val == "COMPLETED" else RuntimeError(f"Job {status_val}"),
                    )
                    return
            time.sleep(0.05)

        events.request.fire(
            request_type="ASYNC_E2E",
            name="Async Job Completion Time",
            response_time=10000.0,
            response_length=0,
            exception=TimeoutError("Async job polling timed out after 10s"),
        )

    @tag("history", "mixed")
    @task(2)
    def list_audit_history(self) -> None:
        self.client.get("/api/v1/audits?limit=20&offset=0", name="GET /api/v1/audits")

    @tag("analytics", "mixed")
    @task(2)
    def get_analytics_summary(self) -> None:
        self.client.get("/api/v1/analytics/summary", name="GET /api/v1/analytics/summary")

    @tag("invariants", "mixed")
    @task(1)
    def verify_invariants(self) -> None:
        scope = {"audit_id": self._last_audit_id} if self._last_audit_id else {}
        with self.client.post(
            "/api/v1/invariants/verify",
            json=scope,
            name="POST /api/v1/invariants/verify",
            catch_response=True,
        ) as resp:
            if resp.status_code == 200 and resp.json().get("overall_status") == "PASS":
                resp.success()
            else:
                resp.failure(f"Invariant check status={resp.status_code}")


class AverageTarget100kUser(VoiceGuardMixedUser):
    """Paced user targeting ~1.16 calls/sec (100,000 calls/day 24h average)."""

    wait_time = constant_pacing(1.0 / 1.16)


class BurstStressUser(VoiceGuardMixedUser):
    """Low-wait user for burst and saturation stress testing."""

    wait_time = between(0.01, 0.05)


class RecoveryProfileShape(LoadTestShape):
    """Optional step-load shape enabled when LOCUST_SHAPE=recovery: burst then cool-down."""

    stages = [
        {"duration": 20, "users": 5, "spawn_rate": 5},
        {"duration": 50, "users": 30, "spawn_rate": 10},
        {"duration": 80, "users": 3, "spawn_rate": 5},
    ]

    def tick(self):
        if os.getenv("LOCUST_SHAPE", "").lower() != "recovery":
            return None
        run_time = self.get_run_time()
        for stage in self.stages:
            if run_time < stage["duration"]:
                return (stage["users"], stage["spawn_rate"])
        return None
