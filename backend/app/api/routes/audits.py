"""Audit API endpoints for synchronous, asynchronous, and batch transcript auditing."""

from fastapi import APIRouter, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse

from app.schemas.audit import AuditResponse, CallAuditRequest, SeverityLevel
from app.schemas.jobs import AuditJobResponse, BatchAuditRequest, BatchAuditResponse
from app.services.audit_service import AuditService, IdempotencyConflictError
from app.services.job_queue import JobQueueService

router = APIRouter(tags=["Audits"])


@router.post(
    "/audits",
    response_model=AuditResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a voice-agent call transcript for synchronous safety auditing",
    description=(
        "Validates transcript data, evaluates PII, configurable policy, and safety rules, "
        "calculates an explainable [0, 100] risk score, and persists redacted findings in SQLite."
    ),
)
async def create_audit(
    request: Request,
    payload: CallAuditRequest,
    idempotency_key: str | None = Header(
        default=None,
        alias="Idempotency-Key",
        min_length=1,
        max_length=128,
        description="Optional client idempotency key for safe retries.",
    ),
) -> JSONResponse:
    """Evaluate a voice-agent call transcript and return structured redacted findings."""
    if idempotency_key is not None and not idempotency_key.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Idempotency-Key header must not be whitespace only.",
        )

    audit_service: AuditService = request.app.state.audit_service
    try:
        result = audit_service.audit_call(payload, idempotency_key=idempotency_key)
    except IdempotencyConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    http_status = status.HTTP_200_OK if result.idempotent_replay else status.HTTP_201_CREATED
    return JSONResponse(status_code=http_status, content=result.model_dump(mode="json"))


@router.get(
    "/audits",
    summary="List recent persisted audit summaries",
)
async def list_audits(
    request: Request,
    severity: SeverityLevel | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    """List persisted audit summary records with optional severity filtering."""
    audit_service: AuditService = request.app.state.audit_service
    return audit_service.list_audits(
        severity=severity.value if severity is not None else None,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/audits/async",
    response_model=AuditJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Enqueue a call transcript for persistent asynchronous auditing",
)
async def create_async_audit(
    request: Request,
    payload: CallAuditRequest,
    idempotency_key: str | None = Header(
        default=None,
        alias="Idempotency-Key",
        min_length=1,
        max_length=128,
        description="Optional client idempotency key for safe async retries.",
    ),
) -> JSONResponse:
    """Persist an audit job in SQLite and return 202 Accepted (or 200 on replay)."""
    if idempotency_key is not None and not idempotency_key.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Idempotency-Key header must not be whitespace only.",
        )

    queue_service: JobQueueService = request.app.state.job_queue_service
    try:
        job = queue_service.enqueue_call(payload, idempotency_key=idempotency_key)
    except IdempotencyConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    http_status = status.HTTP_200_OK if job.idempotent_replay else status.HTTP_202_ACCEPTED
    return JSONResponse(status_code=http_status, content=job.model_dump(mode="json"))


@router.post(
    "/audits/batch",
    response_model=BatchAuditResponse,
    summary="Submit a bounded batch of transcripts (up to 50) in async or sync mode",
)
async def create_batch_audit(
    request: Request,
    payload: BatchAuditRequest,
) -> JSONResponse:
    """Ingest a batch of transcripts while preserving per-item idempotency and conflict reporting."""
    queue_service: JobQueueService = request.app.state.job_queue_service
    batch_result = queue_service.process_batch(payload)
    http_status = (
        status.HTTP_202_ACCEPTED
        if payload.mode == "async" and batch_result.accepted_count > 0
        else status.HTTP_200_OK
    )
    return JSONResponse(status_code=http_status, content=batch_result.model_dump(mode="json"))


@router.get(
    "/audits/jobs/{job_id}",
    response_model=AuditJobResponse,
    summary="Retrieve asynchronous audit job status",
)
async def get_audit_job(request: Request, job_id: str) -> AuditJobResponse:
    """Return persistent job queue status, attempts, and resulting audit_id if completed."""
    queue_service: JobQueueService = request.app.state.job_queue_service
    job = queue_service.get_job(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit job '{job_id}' was not found.",
        )
    return job


@router.get(
    "/audits/{audit_id}",
    response_model=AuditResponse,
    summary="Retrieve a persisted audit result by ID",
)
async def get_audit_by_id(request: Request, audit_id: str) -> AuditResponse:
    """Fetch a previously persisted audit record and its redacted findings."""
    audit_service: AuditService = request.app.state.audit_service
    result = audit_service.get_audit(audit_id)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit '{audit_id}' was not found.",
        )
    return result
