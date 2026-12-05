"""FastAPI application factory, lifecycle wiring, middleware, and global exception handling."""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging
import sqlite3
import time
from typing import AsyncIterator
from uuid import uuid4

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routes.analytics import router as analytics_router
from app.api.routes.audits import router as audits_router
from app.api.routes.health import router as health_router
from app.api.routes.invariants import router as invariants_router
from app.api.routes.policies import router as policies_router
from app.config import Settings, get_settings
from app.db.database import DatabaseManager
from app.db.repository import AuditRepository
from app.logging_config import (
    configure_logging,
    request_id_ctx,
    sanitize_validation_errors,
)
from app.rules.loader import PolicyConfig, get_default_policy, load_policy_from_file
from app.services.analytics_service import AnalyticsService
from app.services.audit_service import AuditService
from app.services.invariant_service import InvariantVerificationService
from app.services.job_queue import AsyncJobWorkerPool, JobQueueService

logger = logging.getLogger("voiceguard.api")


class _PayloadTooLargeError(Exception):
    """Internal signal raised when streamed request bytes exceed max_request_body_bytes."""


class RequestBodyLimitMiddleware:
    """ASGI middleware enforcing max_request_body_bytes for both Content-Length and chunked bodies."""

    def __init__(self, app, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        req_id = request_id_ctx.get()
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                content_length = int(raw_cl.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                resp = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error": "invalid_content_length",
                        "message": "Invalid Content-Length header.",
                        "request_id": req_id,
                    },
                )
                await resp(scope, receive, send)
                return

            if content_length < 0:
                resp = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error": "invalid_content_length",
                        "message": "Invalid Content-Length header.",
                        "request_id": req_id,
                    },
                )
                await resp(scope, receive, send)
                return

            if content_length > self.max_body_bytes:
                resp = JSONResponse(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    content={
                        "error": "payload_too_large",
                        "message": "Request body exceeds maximum allowed size.",
                        "request_id": req_id,
                    },
                )
                await resp(scope, receive, send)
                return

        bytes_received = 0
        response_started = False

        async def limited_receive():
            nonlocal bytes_received
            message = await receive()
            if message.get("type") == "http.request":
                bytes_received += len(message.get("body", b""))
                if bytes_received > self.max_body_bytes:
                    raise _PayloadTooLargeError()
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _PayloadTooLargeError:
            logger.warning(
                "Request body exceeded configured limit",
                extra={"path": scope.get("path"), "bytes_received": bytes_received},
            )
            if not response_started:
                resp = JSONResponse(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    content={
                        "error": "payload_too_large",
                        "message": "Request body exceeds maximum allowed size.",
                        "request_id": request_id_ctx.get(),
                    },
                )
                await resp(scope, receive, send)


def create_app(
    settings: Settings | None = None,
    policy_config: PolicyConfig | None = None,
) -> FastAPI:
    """Create and configure a VoiceGuard AI FastAPI application instance."""
    resolved_settings = settings or get_settings()
    if policy_config is not None:
        resolved_policy = policy_config
    elif resolved_settings.policy_path is not None:
        resolved_policy = load_policy_from_file(resolved_settings.policy_path)
    else:
        resolved_policy = get_default_policy()
    configure_logging(resolved_settings.log_level)

    db_manager = DatabaseManager(
        database_path=resolved_settings.database_path,
        busy_timeout_ms=resolved_settings.sqlite_busy_timeout_ms,
    )
    audit_repository = AuditRepository(db_manager)
    audit_service = AuditService(repository=audit_repository, policy=resolved_policy)
    invariant_service = InvariantVerificationService(
        repository=audit_repository, audit_service=audit_service
    )
    analytics_service = AnalyticsService(repository=audit_repository)
    worker_pool = AsyncJobWorkerPool(
        repository=audit_repository,
        audit_service=audit_service,
        settings=resolved_settings,
    )
    job_queue_service = JobQueueService(
        repository=audit_repository,
        audit_service=audit_service,
        max_attempts=resolved_settings.job_max_attempts,
        wakeup_callback=worker_pool.wakeup,
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Initializing VoiceGuard AI backend",
            extra={
                "environment": resolved_settings.environment,
                "database_path": db_manager.database_path,
                "policy_version": resolved_policy.version_tag,
                "worker_enabled": resolved_settings.worker_enabled,
            },
        )
        db_manager.initialize()
        with db_manager.transaction() as conn:
            audit_repository.ensure_policy_version(
                conn, resolved_policy, datetime.now(timezone.utc).isoformat()
            )
        if resolved_settings.worker_enabled:
            await worker_pool.start()
        yield
        if resolved_settings.worker_enabled:
            await worker_pool.stop()
        logger.info("Shutting down VoiceGuard AI backend")

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description=resolved_settings.app_description,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    app.state.settings = resolved_settings
    app.state.db = db_manager
    app.state.audit_repository = audit_repository
    app.state.audit_service = audit_service
    app.state.invariant_service = invariant_service
    app.state.analytics_service = analytics_service
    app.state.job_queue_service = job_queue_service
    app.state.worker_pool = worker_pool

    app.add_middleware(
        RequestBodyLimitMiddleware,
        max_body_bytes=resolved_settings.max_request_body_bytes,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials="*" not in resolved_settings.cors_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def request_context_middleware(request: Request, call_next):
        incoming_id = request.headers.get("X-Request-ID", "").strip()
        req_id = incoming_id[:64] if incoming_id and incoming_id.isascii() else str(uuid4())
        token = request_id_ctx.set(req_id)
        start = time.perf_counter()

        try:
            response = await call_next(request)
            duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
            response.headers["X-Request-ID"] = req_id

            logger.info(
                "HTTP request completed",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                },
            )
            return response
        finally:
            request_id_ctx.reset(token)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = request_id_ctx.get()
        sanitized = sanitize_validation_errors(exc.errors())
        logger.warning(
            "Request validation failed",
            extra={
                "method": request.method,
                "path": request.url.path,
                "error_count": len(sanitized),
            },
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": "validation_error",
                "message": "Request payload failed schema validation.",
                "details": sanitized,
                "request_id": req_id,
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        req_id = request_id_ctx.get()
        logger.warning(
            "HTTP exception returned",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": exc.status_code,
            },
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": "http_error",
                "message": str(exc.detail),
                "request_id": req_id,
            },
        )

    @app.exception_handler(sqlite3.Error)
    async def sqlite_exception_handler(request: Request, exc: sqlite3.Error) -> JSONResponse:
        req_id = request_id_ctx.get()
        logger.exception(
            "Database error encountered",
            extra={"method": request.method, "path": request.url.path},
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "error": "database_error",
                "message": "Database service temporarily unavailable.",
                "request_id": req_id,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = request_id_ctx.get()
        logger.exception(
            "Unhandled server exception",
            extra={"method": request.method, "path": request.url.path},
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "internal_server_error",
                "message": "An unexpected internal error occurred.",
                "request_id": req_id,
            },
        )

    # Expose both root /health (for container probes) and versioned /api/v1 endpoints.
    app.include_router(health_router)
    app.include_router(health_router, prefix=resolved_settings.api_v1_prefix)
    app.include_router(audits_router, prefix=resolved_settings.api_v1_prefix)
    app.include_router(invariants_router, prefix=resolved_settings.api_v1_prefix)
    app.include_router(analytics_router, prefix=resolved_settings.api_v1_prefix)
    app.include_router(policies_router, prefix=resolved_settings.api_v1_prefix)

    return app


app = create_app()
