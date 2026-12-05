"""Typed application configuration loaded safely from environment variables."""

from functools import lru_cache
import json
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the VoiceGuard AI backend.

    All environment overrides use the ``VOICEGUARD_`` prefix so configuration
    remains isolated from unrelated host environment variables.
    """

    model_config = SettingsConfigDict(
        env_prefix="VOICEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VoiceGuard AI"
    app_version: str = "0.1.0"
    app_description: str = (
        "Autonomous AI voice agent safety auditing, policy compliance, "
        "and invariant verification platform."
    )
    environment: Literal["development", "test", "production"] = "development"
    api_v1_prefix: str = "/api/v1"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    database_path: Path = Path("data/voiceguard.db")
    sqlite_busy_timeout_ms: int = Field(default=5000, ge=500, le=60000)
    policy_path: Path | None = None

    max_request_body_bytes: int = Field(default=5 * 1024 * 1024, ge=1024)
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://localhost",
        ]
    )

    # Background worker & SQLite job queue settings
    worker_enabled: bool = True
    worker_concurrency: int = Field(default=2, ge=1, le=16)
    worker_poll_interval_seconds: float = Field(default=0.05, ge=0.01, le=5.0)
    worker_shutdown_timeout_seconds: float = Field(default=5.0, ge=0.1, le=60.0)
    job_max_attempts: int = Field(default=3, ge=1, le=10)
    job_retry_backoff_seconds: float = Field(default=0.25, ge=0.0, le=60.0)
    job_lease_timeout_seconds: float = Field(default=30.0, ge=0.5, le=600.0)

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: Any) -> list[str]:
        """Accept either a JSON list or comma-separated string of CORS origins."""
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                if not isinstance(parsed, list):
                    raise ValueError("VOICEGUARD_CORS_ORIGINS JSON must be an array of strings.")
                return [str(item).strip() for item in parsed if str(item).strip()]
            return [part.strip() for part in stripped.split(",") if part.strip()]
        if isinstance(value, (list, tuple)):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("cors_origins must be a list of origin strings or comma-separated string.")

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        """Disallow unrestricted wildcard CORS origins in production."""
        if self.environment == "production" and "*" in self.cors_origins:
            raise ValueError("Wildcard CORS origin '*' is not permitted in production.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance for production runtime."""
    return Settings()
