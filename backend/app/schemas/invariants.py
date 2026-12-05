"""Pydantic v2 schemas for automated invariant verification endpoints."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class InvariantVerifyRequest(BaseModel):
    """Optional scope parameters for triggering an invariant verification run."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Optional specific audit_id to verify; omit for system-wide sweep.",
    )
    invariants: list[str] | None = Field(
        default=None,
        description="Optional subset of invariant names to execute.",
    )


class InvariantResultItem(BaseModel):
    """Structured outcome of a single invariant check."""

    model_config = ConfigDict(extra="forbid")

    verification_id: str
    invariant_name: str
    status: Literal["PASS", "FAIL"]
    passed: bool
    explanation: str
    checked_at: str
    audit_id: str | None = None
    run_scope: Literal["PER_AUDIT", "SWEEP"] = "SWEEP"
    details: dict[str, Any] = Field(default_factory=dict)


class InvariantVerifyResponse(BaseModel):
    """Aggregated response returned by POST /api/v1/invariants/verify."""

    model_config = ConfigDict(extra="forbid")

    overall_status: Literal["PASS", "FAIL"]
    total_checked: int
    passed_count: int
    failed_count: int
    checked_at: str
    results: list[InvariantResultItem]


class InvariantResultsListResponse(BaseModel):
    """Paginated list of historical invariant verification results."""

    model_config = ConfigDict(extra="forbid")

    total: int
    items: list[InvariantResultItem]
