"""Analytics endpoints returning aggregated audit, severity, and queue metrics."""

from fastapi import APIRouter, Query, Request

from app.schemas.analytics import AnalyticsSummaryResponse
from app.services.analytics_service import AnalyticsService

router = APIRouter(tags=["Analytics"])


@router.get(
    "/analytics/summary",
    response_model=AnalyticsSummaryResponse,
    summary="Aggregated audit, severity, finding category, and queue metrics",
)
async def get_analytics_summary(
    request: Request,
    recent_limit: int = Query(default=10, ge=1, le=50),
) -> AnalyticsSummaryResponse:
    """Return aggregated metrics computed via indexed SQLite queries."""
    service: AnalyticsService = request.app.state.analytics_service
    return service.get_summary(recent_limit=recent_limit)
