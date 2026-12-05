"""Pydantic v2 schemas for aggregated audit and job queue analytics."""

from pydantic import BaseModel, ConfigDict

from app.schemas.audit import SeverityLevel


class RecentAuditItem(BaseModel):
    """Redacted summary row for recent audit activity."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    call_id: str
    agent_id: str
    severity: SeverityLevel
    risk_score: float
    finding_count: int
    processing_ms: float
    created_at: str


class JobQueueStatusCounts(BaseModel):
    """Counts of persistent audit jobs by lifecycle status."""

    model_config = ConfigDict(extra="forbid")

    pending: int
    processing: int
    completed: int
    failed: int
    total: int


class AnalyticsSummaryResponse(BaseModel):
    """Aggregated safety, policy, and queue metrics for analytics consumers."""

    model_config = ConfigDict(extra="forbid")

    total_audits: int
    flagged_calls: int
    average_risk_score: float
    average_processing_ms: float
    findings_by_category: dict[str, int]
    severity_distribution: dict[str, int]
    job_queue_status: JobQueueStatusCounts
    recent_audits: list[RecentAuditItem]
