"""Invariant verification API endpoints."""

from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.schemas.invariants import (
    InvariantResultItem,
    InvariantResultsListResponse,
    InvariantVerifyRequest,
    InvariantVerifyResponse,
)
from app.services.invariant_service import InvariantVerificationService

router = APIRouter(tags=["Invariants"])


@router.post(
    "/invariants/verify",
    response_model=InvariantVerifyResponse,
    summary="Execute automated invariant verification checks",
    description=(
        "Verifies idempotency uniqueness, deterministic scoring, evidence integrity, "
        "critical severity floor, PII protection, database consistency, and concurrency convergence."
    ),
)
async def verify_invariants(
    request: Request,
    payload: InvariantVerifyRequest | None = None,
) -> InvariantVerifyResponse:
    """Run invariant checks across persisted state and store structured results."""
    service: InvariantVerificationService = request.app.state.invariant_service
    body = payload or InvariantVerifyRequest()
    try:
        return service.verify(
            audit_id=body.audit_id,
            invariant_names=body.invariants,
            persist=True,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc


@router.get(
    "/invariants/results",
    response_model=InvariantResultsListResponse,
    summary="List persisted invariant verification results",
)
async def list_invariant_results(
    request: Request,
    invariant_name: str | None = Query(default=None),
    result_status: Literal["PASS", "FAIL"] | None = Query(default=None, alias="status"),
    audit_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> InvariantResultsListResponse:
    """Retrieve historical invariant verification outcomes with optional filtering."""
    service: InvariantVerificationService = request.app.state.invariant_service
    return service.list_results(
        invariant_name=invariant_name,
        status_filter=result_status,
        audit_id=audit_id,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/invariants/results/{verification_id}",
    response_model=InvariantResultItem,
    summary="Retrieve a single invariant verification result by ID",
)
async def get_invariant_result(request: Request, verification_id: str) -> InvariantResultItem:
    """Fetch a single persisted invariant check outcome."""
    service: InvariantVerificationService = request.app.state.invariant_service
    item = service.get_result(verification_id)
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Invariant verification '{verification_id}' was not found.",
        )
    return item
