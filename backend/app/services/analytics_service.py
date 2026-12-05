"""Analytics aggregation service backed by indexed SQLite queries."""

from app.db.repository import AuditRepository
from app.schemas.analytics import AnalyticsSummaryResponse


class AnalyticsService:
    """Provides read-only audit, finding, severity, and job queue aggregations."""

    def __init__(self, repository: AuditRepository) -> None:
        self._repository = repository

    def get_summary(self, recent_limit: int = 10) -> AnalyticsSummaryResponse:
        """Return aggregated platform audit metrics and queue status."""
        raw = self._repository.get_analytics_summary(recent_limit=recent_limit)
        return AnalyticsSummaryResponse(**raw)
