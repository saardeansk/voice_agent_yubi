"""Pydantic v2 schemas for asynchronous and batch audit job ingestion."""

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.audit import AuditResponse, CallAuditRequest

MAX_BATCH_SIZE = 50


class JobStatus(str, Enum):
    """Lifecycle states of a persistent SQLite-backed audit job."""

    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AuditJobResponse(BaseModel):
    """Status representation of a queued or completed asynchronous audit job."""

    model_config = ConfigDict(extra="forbid")

    job_id: str
    call_id: str
    status: JobStatus
    attempt_count: int = Field(..., ge=0)
    max_attempts: int = Field(..., ge=1)
    audit_id: str | None = None
    error_message: str | None = None
    idempotent_replay: bool = False
    created_at: str
    updated_at: str
    completed_at: str | None = None


class BatchAuditItem(BaseModel):
    """Single item within a batch audit ingestion request."""

    model_config = ConfigDict(extra="forbid")

    call: CallAuditRequest
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("idempotency_key")
    @classmethod
    def validate_idem_key(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("idempotency_key must not be whitespace only.")
        return value.strip() if value is not None else None


class BatchAuditRequest(BaseModel):
    """Batch submission payload supporting asynchronous enqueue or synchronous evaluation."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["async", "sync"] = "async"
    items: list[BatchAuditItem] = Field(..., min_length=1, max_length=MAX_BATCH_SIZE)


class BatchAuditItemResult(BaseModel):
    """Per-item outcome inside a batch audit response."""

    model_config = ConfigDict(extra="forbid")

    index: int
    call_id: str
    outcome: Literal["enqueued", "completed", "replayed", "conflict"]
    job: AuditJobResponse | None = None
    audit: AuditResponse | None = None
    error: str | None = None


class BatchAuditResponse(BaseModel):
    """Summary response for POST /api/v1/audits/batch."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["async", "sync"]
    total_items: int
    accepted_count: int
    replayed_count: int
    conflict_count: int
    items: list[BatchAuditItemResult]
