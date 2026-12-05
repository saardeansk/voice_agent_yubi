"""Health check endpoint verifying service liveness and SQLite readiness."""

from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter(tags=["Health"])


class DatabaseHealth(BaseModel):
    """Diagnostics for SQLite connectivity and runtime PRAGMA state."""

    connected: bool
    journal_mode: str
    foreign_keys_enabled: bool
    busy_timeout_ms: int
    schema_ready: bool
    missing_tables: list[str]


class HealthResponse(BaseModel):
    """Structured health check response model."""

    status: Literal["healthy", "degraded"]
    service: str
    version: str
    environment: str
    database: DatabaseHealth
    timestamp: datetime


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service and database health check",
    description=(
        "Verifies FastAPI process liveness, SQLite WAL & foreign-key PRAGMAs, "
        "and presence of core schema tables."
    ),
)
async def get_health(request: Request) -> JSONResponse:
    """Return service and database readiness status."""
    settings = request.app.state.settings
    db = request.app.state.db

    db_status = db.health_check()
    is_healthy = (
        db_status["connected"]
        and db_status["foreign_keys_enabled"]
        and db_status["schema_ready"]
    )
    payload = HealthResponse(
        status="healthy" if is_healthy else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        database=DatabaseHealth(**db_status),
        timestamp=datetime.now(timezone.utc),
    )

    http_status = status.HTTP_200_OK if is_healthy else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_status, content=payload.model_dump(mode="json"))
