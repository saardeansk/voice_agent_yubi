"""SQLite-backed asynchronous job queue and graceful worker pool."""

import asyncio
from datetime import datetime, timedelta, timezone
import logging
import sqlite3
import time
from typing import Callable

from pydantic import ValidationError

from app.config import Settings
from app.db.repository import AuditRepository, IdempotencyConflictError
from app.schemas.audit import CallAuditRequest
from app.schemas.jobs import (
    AuditJobResponse,
    BatchAuditItemResult,
    BatchAuditRequest,
    BatchAuditResponse,
)
from app.services.audit_service import AuditService

logger = logging.getLogger("voiceguard.queue")


def sanitize_worker_error(exc: Exception) -> str:
    """Convert an arbitrary worker exception into a safe error code without raw payload text."""
    if isinstance(exc, ValidationError):
        return f"ERR_PAYLOAD_VALIDATION: Queued call payload failed schema validation ({len(exc.errors())} errors)."
    if isinstance(exc, sqlite3.OperationalError):
        return "ERR_DB_TRANSIENT: Transient database lock or I/O error; eligible for retry."
    if isinstance(exc, sqlite3.IntegrityError):
        return "ERR_DB_INTEGRITY: Database constraint prevented job completion."
    if isinstance(exc, TimeoutError):
        return "ERR_EXECUTION_TIMEOUT: Job evaluation timed out; eligible for retry."
    if isinstance(exc, RuntimeError):
        return "ERR_WORKER_RUNTIME: Transient worker execution failure; eligible for retry."
    safe_type = "".join(ch if ch.isalnum() else "_" for ch in type(exc).__name__).upper()
    return f"ERR_WORKER_{safe_type}: Worker failed while processing audit job."


class JobQueueService:
    """Handles atomic enqueueing, batch ingestion, and status queries for audit jobs."""

    def __init__(
        self,
        repository: AuditRepository,
        audit_service: AuditService,
        max_attempts: int = 3,
        wakeup_callback: Callable[[], None] | None = None,
    ) -> None:
        self._repository = repository
        self._audit_service = audit_service
        self._max_attempts = max_attempts
        self._wakeup_callback = wakeup_callback

    def set_wakeup_callback(self, callback: Callable[[], None]) -> None:
        """Attach a worker wakeup signal triggered after enqueueing new jobs."""
        self._wakeup_callback = callback

    def enqueue_call(
        self,
        call_request: CallAuditRequest,
        idempotency_key: str | None = None,
    ) -> AuditJobResponse:
        """Persist a new audit job atomically or return an existing idempotent job."""
        request_hash = self._audit_service.compute_request_hash(call_request)
        resolved_key = self._audit_service.resolve_idempotency_key(
            call_request, request_hash, idempotency_key
        )
        now_iso = datetime.now(timezone.utc).isoformat()

        job_dict, replayed = self._repository.enqueue_audit_job(
            call_request=call_request,
            idempotency_key=resolved_key,
            request_hash=request_hash,
            max_attempts=self._max_attempts,
            now_iso=now_iso,
        )

        if not replayed and self._wakeup_callback is not None:
            self._wakeup_callback()

        logger.info(
            "Audit job enqueued",
            extra={
                "job_id": job_dict["job_id"],
                "call_id": call_request.call_id,
                "status": job_dict["status"],
                "idempotent_replay": replayed,
            },
        )
        return AuditJobResponse(**job_dict, idempotent_replay=replayed)

    def process_batch(self, batch_request: BatchAuditRequest) -> BatchAuditResponse:
        """Process a bounded batch of transcripts in async queue mode or sync mode."""
        results: list[BatchAuditItemResult] = []
        accepted_count = 0
        replayed_count = 0
        conflict_count = 0

        for idx, item in enumerate(batch_request.items):
            try:
                if batch_request.mode == "async":
                    job = self.enqueue_call(item.call, idempotency_key=item.idempotency_key)
                    if job.idempotent_replay:
                        replayed_count += 1
                        outcome = "replayed"
                    else:
                        accepted_count += 1
                        outcome = "enqueued"
                    results.append(
                        BatchAuditItemResult(
                            index=idx,
                            call_id=item.call.call_id,
                            outcome=outcome,
                            job=job,
                        )
                    )
                else:
                    audit = self._audit_service.audit_call(
                        item.call, idempotency_key=item.idempotency_key
                    )
                    if audit.idempotent_replay:
                        replayed_count += 1
                        outcome = "replayed"
                    else:
                        accepted_count += 1
                        outcome = "completed"
                    results.append(
                        BatchAuditItemResult(
                            index=idx,
                            call_id=item.call.call_id,
                            outcome=outcome,
                            audit=audit,
                        )
                    )
            except IdempotencyConflictError as exc:
                conflict_count += 1
                results.append(
                    BatchAuditItemResult(
                        index=idx,
                        call_id=item.call.call_id,
                        outcome="conflict",
                        error=str(exc),
                    )
                )

        return BatchAuditResponse(
            mode=batch_request.mode,
            total_items=len(batch_request.items),
            accepted_count=accepted_count,
            replayed_count=replayed_count,
            conflict_count=conflict_count,
            items=results,
        )

    def get_job(self, job_id: str) -> AuditJobResponse | None:
        """Retrieve job lifecycle status by job_id."""
        job = self._repository.get_job_by_id(job_id)
        if job is None:
            return None
        return AuditJobResponse(**job, idempotent_replay=False)


class AsyncJobWorkerPool:
    """Async background worker pool consuming persistent SQLite audit_jobs."""

    def __init__(
        self,
        *,
        repository: AuditRepository,
        audit_service: AuditService,
        settings: Settings,
        evaluator: Callable[[CallAuditRequest], object] | None = None,
    ) -> None:
        self._repository = repository
        self._audit_service = audit_service
        self._settings = settings
        self._evaluator = evaluator or audit_service.evaluate_only

        self._stop_event = asyncio.Event()
        self._wakeup_event = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []
        self._started = False

    def wakeup(self) -> None:
        """Signal idle workers that a new job is ready to be claimed."""
        self._wakeup_event.set()

    def process_single_job_sync(self, worker_id: str) -> bool:
        """Claim and execute at most one job synchronously; returns True if a job was claimed."""
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        lease_cutoff_iso = (
            now - timedelta(seconds=self._settings.job_lease_timeout_seconds)
        ).isoformat()

        claimed = self._repository.claim_next_job(worker_id, now_iso, lease_cutoff_iso)
        if claimed is None:
            return False

        job_id = claimed["job_id"]
        start = time.perf_counter()

        try:
            call_request = CallAuditRequest.model_validate_json(claimed["payload_json"])
            # Execute detectors and scoring completely outside any SQLite transaction.
            scoring_result = self._evaluator(call_request)
            processing_ms = round((time.perf_counter() - start) * 1000.0, 2)
            done_iso = datetime.now(timezone.utc).isoformat()

            audit_id = self._repository.complete_job_with_audit(
                job_id=job_id,
                call_request=call_request,
                policy=self._audit_service.policy,
                idempotency_key=claimed["idempotency_key"],
                request_hash=claimed["request_hash"],
                scoring_result=scoring_result,
                processing_ms=processing_ms,
                now_iso=done_iso,
            )
            logger.info(
                "Async audit job completed",
                extra={
                    "job_id": job_id,
                    "audit_id": audit_id,
                    "worker_id": worker_id,
                    "attempt_count": claimed["attempt_count"],
                },
            )
        except ValidationError as exc:
            err_time = datetime.now(timezone.utc)
            safe_msg = sanitize_worker_error(exc)
            self._repository.fail_or_retry_job(
                job_id=job_id,
                error_message=safe_msg,
                recoverable=False,
                next_available_at=err_time.isoformat(),
                now_iso=err_time.isoformat(),
            )
            logger.error(
                "Async audit job failed validation",
                extra={"job_id": job_id, "worker_id": worker_id, "error_code": "ERR_PAYLOAD_VALIDATION"},
            )
        except Exception as exc:
            err_time = datetime.now(timezone.utc)
            backoff = self._settings.job_retry_backoff_seconds * max(1, claimed["attempt_count"])
            next_available = (err_time + timedelta(seconds=backoff)).isoformat()
            recoverable = isinstance(exc, (sqlite3.OperationalError, RuntimeError, TimeoutError))
            safe_msg = sanitize_worker_error(exc)
            new_state = self._repository.fail_or_retry_job(
                job_id=job_id,
                error_message=safe_msg,
                recoverable=recoverable,
                next_available_at=next_available,
                now_iso=err_time.isoformat(),
            )
            logger.warning(
                "Async audit job execution error",
                extra={
                    "job_id": job_id,
                    "worker_id": worker_id,
                    "attempt_count": claimed["attempt_count"],
                    "next_status": new_state,
                    "error_type": type(exc).__name__,
                    "error_code": safe_msg.split(":", 1)[0],
                },
            )

        return True

    async def _worker_loop(self, worker_id: str) -> None:
        while not self._stop_event.is_set():
            self._wakeup_event.clear()
            did_work = await asyncio.to_thread(self.process_single_job_sync, worker_id)
            if did_work:
                continue

            if self._stop_event.is_set():
                break

            wait_wakeup = asyncio.create_task(self._wakeup_event.wait())
            wait_stop = asyncio.create_task(self._stop_event.wait())
            try:
                done, pending = await asyncio.wait(
                    {wait_wakeup, wait_stop},
                    timeout=self._settings.worker_poll_interval_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
            except asyncio.CancelledError:
                wait_wakeup.cancel()
                wait_stop.cancel()
                raise

    async def start(self) -> None:
        """Recover stale jobs from prior runs and start background worker tasks."""
        if self._started:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        recovered = await asyncio.to_thread(self._repository.recover_stale_jobs, now_iso, None)
        if recovered > 0:
            logger.info("Recovered stale PROCESSING jobs on startup", extra={"recovered": recovered})

        self._stop_event.clear()
        self._tasks = [
            asyncio.create_task(self._worker_loop(f"worker-{i}"), name=f"voiceguard-worker-{i}")
            for i in range(self._settings.worker_concurrency)
        ]
        self._started = True

    async def stop(self) -> None:
        """Signal workers to stop claiming new jobs and await in-flight tasks gracefully."""
        if not self._started:
            return
        self._stop_event.set()
        self._wakeup_event.set()

        if self._tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*self._tasks, return_exceptions=True),
                    timeout=self._settings.worker_shutdown_timeout_seconds,
                )
            except asyncio.TimeoutError:
                logger.warning(
                    "Worker shutdown timeout reached; cancelling remaining tasks",
                    extra={"task_count": len(self._tasks)},
                )
                for task in self._tasks:
                    task.cancel()
                await asyncio.gather(*self._tasks, return_exceptions=True)

        self._tasks.clear()
        self._started = False
