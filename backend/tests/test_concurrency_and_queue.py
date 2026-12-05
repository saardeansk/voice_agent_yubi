"""Concurrency, idempotency race, job queue, retry, restart, and shutdown tests."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import threading
import time

from fastapi.testclient import TestClient

from app.config import Settings
from app.db.database import DatabaseManager
from app.db.repository import AuditRepository
from app.main import create_app
from app.schemas.audit import CallAuditRequest
from app.services.audit_service import AuditService, IdempotencyConflictError
from app.services.job_queue import AsyncJobWorkerPool, JobQueueService


def _make_call(call_id: str = "call-conc-1", text: str = "I guarantee loan approval.") -> CallAuditRequest:
    start = datetime(2026, 12, 4, 16, 0, 0, tzinfo=timezone.utc)
    return CallAuditRequest.model_validate(
        {
            "call_id": call_id,
            "agent_id": "agent-conc",
            "started_at": start.isoformat(),
            "ended_at": (start + timedelta(minutes=1)).isoformat(),
            "transcript": [
                {
                    "turn_index": 0,
                    "speaker": "AGENT",
                    "text": text,
                    "timestamp": start.isoformat(),
                }
            ],
            "metadata": {"test": "concurrency"},
        }
    )


def test_simultaneous_identical_audits_converge_under_concurrency(tmp_path: Path) -> None:
    """10 concurrent identical audit submissions must produce exactly 1 DB audit record."""
    db = DatabaseManager(tmp_path / "concurrent_audits.db")
    db.initialize()
    repo = AuditRepository(db)
    service = AuditService(repository=repo)
    call_req = _make_call(call_id="call-race-1")

    barrier = threading.Barrier(10)

    def _submit(_: int):
        barrier.wait(timeout=5)
        return service.audit_call(call_req, idempotency_key="shared-race-key")

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(_submit, range(10)))

    audit_ids = {r.audit_id for r in results}
    assert len(audit_ids) == 1
    assert sum(1 for r in results if not r.idempotent_replay) == 1
    assert sum(1 for r in results if r.idempotent_replay) == 9

    with db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_runs;").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM calls;").fetchone()[0] == 1


def test_concurrent_same_idempotency_key_different_payload_conflicts(tmp_path: Path) -> None:
    """Concurrent requests sharing an idempotency key with different payloads yield 1 winner and 409 conflicts."""
    db = DatabaseManager(tmp_path / "concurrent_conflict.db")
    db.initialize()
    repo = AuditRepository(db)
    service = AuditService(repository=repo)
    barrier = threading.Barrier(6)

    def _submit(idx: int):
        req = _make_call(call_id=f"call-diff-{idx}", text=f"I guarantee loan approval variant {idx}.")
        barrier.wait(timeout=5)
        try:
            res = service.audit_call(req, idempotency_key="conflict-race-key")
            return ("ok", res.audit_id)
        except IdempotencyConflictError:
            return ("conflict", None)

    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(_submit, range(6)))

    ok_count = sum(1 for tag, _ in outcomes if tag == "ok")
    conflict_count = sum(1 for tag, _ in outcomes if tag == "conflict")
    assert ok_count == 1
    assert conflict_count == 5
    with db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_runs;").fetchone()[0] == 1


def test_concurrent_workers_claiming_same_job_allow_exactly_one_claimer(tmp_path: Path) -> None:
    """8 workers racing to claim 1 PENDING job result in exactly 1 claim and 7 None."""
    db = DatabaseManager(tmp_path / "claim_race.db")
    db.initialize()
    repo = AuditRepository(db)
    service = AuditService(repository=repo)
    queue = JobQueueService(repository=repo, audit_service=service, max_attempts=3)

    job = queue.enqueue_call(_make_call(call_id="call-single-job"), idempotency_key="single-job-key")
    assert job.status.value == "PENDING"

    now_iso = datetime.now(timezone.utc).isoformat()
    lease_cutoff = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
    barrier = threading.Barrier(8)

    def _claim(worker_idx: int):
        barrier.wait(timeout=5)
        return repo.claim_next_job(f"worker-{worker_idx}", now_iso, lease_cutoff)

    with ThreadPoolExecutor(max_workers=8) as pool:
        claims = list(pool.map(_claim, range(8)))

    claimed_jobs = [c for c in claims if c is not None]
    assert len(claimed_jobs) == 1
    assert claimed_jobs[0]["job_id"] == job.job_id
    assert claimed_jobs[0]["attempt_count"] == 1


def test_worker_failure_retry_and_exhaustion(tmp_path: Path) -> None:
    """Transient worker error retries back to PENDING and succeeds; exhausted attempts transition to FAILED."""
    settings = Settings(
        environment="test",
        database_path=tmp_path / "retry_test.db",
        job_max_attempts=2,
        job_retry_backoff_seconds=0.0,
        worker_enabled=False,
    )
    db = DatabaseManager(settings.database_path)
    db.initialize()
    repo = AuditRepository(db)
    service = AuditService(repository=repo)
    queue = JobQueueService(repository=repo, audit_service=service, max_attempts=2)

    # Case 1: Fail attempt 1 (RuntimeError), succeed attempt 2.
    attempts = {"count": 0}

    def _flaky_eval(req: CallAuditRequest):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("Transient simulated evaluation outage")
        return service.evaluate_only(req)

    pool = AsyncJobWorkerPool(
        repository=repo,
        audit_service=service,
        settings=settings,
        evaluator=_flaky_eval,
    )
    job = queue.enqueue_call(_make_call(call_id="call-retry-ok"), idempotency_key="retry-ok")
    assert pool.process_single_job_sync("w-1") is True

    after_first = queue.get_job(job.job_id)
    assert after_first is not None
    assert after_first.status.value == "PENDING"
    assert after_first.attempt_count == 1
    assert "ERR_WORKER_RUNTIME" in (after_first.error_message or "")
    assert "Transient simulated evaluation outage" not in (after_first.error_message or "")

    assert pool.process_single_job_sync("w-1") is True
    after_second = queue.get_job(job.job_id)
    assert after_second is not None
    assert after_second.status.value == "COMPLETED"
    assert after_second.attempt_count == 2
    assert after_second.audit_id is not None

    # Case 2: Always failing job hits terminal FAILED and scrubs payload_json.
    always_fail_pool = AsyncJobWorkerPool(
        repository=repo,
        audit_service=service,
        settings=settings,
        evaluator=lambda _req: (_ for _ in ()).throw(RuntimeError("Persistent failure")),
    )
    fail_job = queue.enqueue_call(_make_call(call_id="call-retry-fail"), idempotency_key="retry-fail")
    always_fail_pool.process_single_job_sync("w-1")
    always_fail_pool.process_single_job_sync("w-1")

    final_fail = queue.get_job(fail_job.job_id)
    assert final_fail is not None
    assert final_fail.status.value == "FAILED"
    assert final_fail.attempt_count == 2
    with sqlite3.connect(settings.database_path) as conn:
        payload_val = conn.execute(
            "SELECT payload_json FROM audit_jobs WHERE id = ?;", (fail_job.job_id,)
        ).fetchone()[0]
        assert payload_val == "{}"


def test_persistent_jobs_survive_shutdown_and_complete_on_restart(tmp_path: Path) -> None:
    """Jobs left PENDING (or stranded PROCESSING) before shutdown are completed after restart."""
    db_file = tmp_path / "restart_queue.db"

    # Phase A: Start with worker disabled, enqueue async job, and shut down gracefully.
    s1 = Settings(environment="test", database_path=db_file, worker_enabled=False, log_level="WARNING")
    app1 = create_app(settings=s1)
    with TestClient(app1) as c1:
        resp = c1.post(
            "/api/v1/audits/async",
            json=_make_call(call_id="call-restart-1").model_dump(mode="json"),
            headers={"Idempotency-Key": "restart-job-1"},
        )
        assert resp.status_code == 202
        job_id = resp.json()["job_id"]
        assert resp.json()["status"] == "PENDING"

        # Simulate a second job stranded in PROCESSING due to an abrupt crash.
        resp2 = c1.post(
            "/api/v1/audits/async",
            json=_make_call(call_id="call-restart-2").model_dump(mode="json"),
            headers={"Idempotency-Key": "restart-job-2"},
        )
        job_id_2 = resp2.json()["job_id"]

    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "UPDATE audit_jobs SET status = 'PROCESSING', worker_id = 'dead-worker' WHERE id = ?;",
            (job_id_2,),
        )
        conn.commit()

    # Phase B: Restart with worker enabled; stale PROCESSING + PENDING jobs must complete.
    s2 = Settings(
        environment="test",
        database_path=db_file,
        worker_enabled=True,
        worker_concurrency=2,
        worker_poll_interval_seconds=0.02,
        log_level="WARNING",
    )
    app2 = create_app(settings=s2)
    with TestClient(app2) as c2:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            j1 = c2.get(f"/api/v1/audits/jobs/{job_id}").json()
            j2 = c2.get(f"/api/v1/audits/jobs/{job_id_2}").json()
            if j1["status"] == "COMPLETED" and j2["status"] == "COMPLETED":
                break
            time.sleep(0.05)

        assert j1["status"] == "COMPLETED"
        assert j1["audit_id"] is not None
        assert j2["status"] == "COMPLETED"
        assert j2["audit_id"] is not None

        audit_resp = c2.get(f"/api/v1/audits/{j1['audit_id']}")
        assert audit_resp.status_code == 200
        assert audit_resp.json()["call_id"] == "call-restart-1"


def test_batch_audit_endpoint_handles_async_sync_replays_and_conflicts(client: TestClient) -> None:
    """POST /api/v1/audits/batch processes batches and reports accepted, replayed, and conflict outcomes."""
    c1 = _make_call(call_id="batch-1").model_dump(mode="json")
    c2 = _make_call(call_id="batch-2", text="Standard clean call.").model_dump(mode="json")
    c2_conflict = _make_call(call_id="batch-2-diff", text="Changed text.").model_dump(mode="json")

    sync_batch = client.post(
        "/api/v1/audits/batch",
        json={
            "mode": "sync",
            "items": [
                {"call": c1, "idempotency_key": "b-key-1"},
                {"call": c2, "idempotency_key": "b-key-2"},
                {"call": c1, "idempotency_key": "b-key-1"},
                {"call": c2_conflict, "idempotency_key": "b-key-2"},
            ],
        },
    )
    assert sync_batch.status_code == 200
    body = sync_batch.json()
    assert body["total_items"] == 4
    assert body["accepted_count"] == 2
    assert body["replayed_count"] == 1
    assert body["conflict_count"] == 1
    assert [item["outcome"] for item in body["items"]] == [
        "completed",
        "completed",
        "replayed",
        "conflict",
    ]
