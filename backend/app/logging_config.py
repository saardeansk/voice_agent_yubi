"""Structured JSON logging configuration with request correlation and PII safety."""

from contextvars import ContextVar
from datetime import datetime, timezone
import json
import logging
import sys
from typing import Any, Sequence

request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)

_STANDARD_LOG_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)

# Fields whose raw values must never appear in logs or echoed error metadata.
_SENSITIVE_FIELD_NAMES = frozenset({"transcript", "text", "metadata"})


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line JSON for reliable ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        req_id = request_id_ctx.get()
        if req_id is not None:
            payload["request_id"] = req_id

        for key, value in record.__dict__.items():
            if key in _STANDARD_LOG_ATTRS or key.startswith("_"):
                continue
            if key in _SENSITIVE_FIELD_NAMES:
                payload[key] = "[REDACTED]"
            else:
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str, ensure_ascii=True)


def configure_logging(log_level: str = "INFO") -> None:
    """Configure root and uvicorn loggers to emit structured JSON without duplicate handlers."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JsonLogFormatter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(level)

    for logger_name in ("uvicorn", "uvicorn.error"):
        target = logging.getLogger(logger_name)
        target.handlers.clear()
        target.addHandler(handler)
        target.setLevel(level)
        target.propagate = False

    # Suppress duplicate uvicorn access logs because request middleware emits structured entries.
    access_logger = logging.getLogger("uvicorn.access")
    access_logger.handlers.clear()
    access_logger.propagate = False


def sanitize_validation_errors(errors: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip raw input payloads from Pydantic validation errors before logging or returning."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        loc = list(err.get("loc", ()))
        entry: dict[str, Any] = {
            "loc": loc,
            "msg": str(err.get("msg", "Validation error")),
            "type": str(err.get("type", "value_error")),
        }
        # Never echo raw transcript, turn text, or metadata inputs.
        if any(str(part) in _SENSITIVE_FIELD_NAMES for part in loc):
            entry["input_omitted"] = True
        sanitized.append(entry)
    return sanitized
