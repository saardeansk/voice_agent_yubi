"""Shared Pytest fixtures for VoiceGuard AI backend foundation tests."""

from pathlib import Path
import sys
from typing import Iterator

from fastapi.testclient import TestClient
import pytest

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.config import Settings
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated test settings backed by a temporary SQLite WAL database."""
    db_file = tmp_path / "voiceguard_test.db"
    return Settings(
        environment="test",
        database_path=db_file,
        sqlite_busy_timeout_ms=5000,
        log_level="WARNING",
    )


@pytest.fixture()
def client(test_settings: Settings) -> Iterator[TestClient]:
    """Provide a FastAPI TestClient with initialized lifespan and isolated DB."""
    app = create_app(settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client
