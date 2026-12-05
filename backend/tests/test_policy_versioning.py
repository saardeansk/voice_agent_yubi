"""Tests for policy version registration, conflict protection, and safe migration across restarts."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.db.repository import PolicyConflictError
from app.main import create_app
from app.rules.loader import get_default_policy, load_policy_from_file


def _call_payload(call_id: str, text: str) -> dict:
    start = datetime(2026, 12, 4, 18, 0, 0, tzinfo=timezone.utc)
    return {
        "call_id": call_id,
        "agent_id": "agent-policy-test",
        "started_at": start.isoformat(),
        "ended_at": (start + timedelta(minutes=1)).isoformat(),
        "transcript": [
            {
                "turn_index": 0,
                "speaker": "AGENT",
                "text": text,
                "timestamp": start.isoformat(),
            }
        ],
        "metadata": {},
    }


def test_first_startup_and_restart_with_same_policy(tmp_path: Path) -> None:
    """First startup registers active policy; restart with identical policy succeeds idempotently."""
    db_file = tmp_path / "startup_same.db"
    settings = Settings(environment="test", database_path=db_file, worker_enabled=False, log_level="WARNING")
    policy = get_default_policy()

    with TestClient(create_app(settings=settings, policy_config=policy)) as c1:
        assert c1.get("/health").status_code == 200

    with sqlite3.connect(db_file) as conn:
        rows = conn.execute(
            "SELECT version_tag, config_hash, is_active FROM policy_versions;"
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == policy.version_tag
        assert rows[0][1] == policy.config_hash()
        assert rows[0][2] == 1

    # Restart with the exact same policy version and hash.
    with TestClient(create_app(settings=settings, policy_config=policy)) as c2:
        assert c2.get("/health").status_code == 200

    with sqlite3.connect(db_file) as conn:
        rows = conn.execute("SELECT version_tag, config_hash FROM policy_versions;").fetchall()
        assert len(rows) == 1


def test_same_version_with_different_hash_raises_policy_conflict(tmp_path: Path) -> None:
    """Modifying rules without bumping version_tag must still fail startup with PolicyConflictError."""
    db_file = tmp_path / "conflict.db"
    settings = Settings(environment="test", database_path=db_file, worker_enabled=False, log_level="WARNING")
    base_policy = get_default_policy()

    with TestClient(create_app(settings=settings, policy_config=base_policy)):
        pass

    mutated = base_policy.model_copy(deep=True)
    mutated.scoring.critical_min_score = 75.0
    assert mutated.version_tag == base_policy.version_tag
    assert mutated.config_hash() != base_policy.config_hash()

    with pytest.raises(PolicyConflictError, match="already exists with a different config hash"):
        with TestClient(create_app(settings=settings, policy_config=mutated)):
            pass


def test_new_policy_version_preserves_historical_records_and_old_version(tmp_path: Path) -> None:
    """Upgrading from v1.0.0 to v1.1.0 preserves v1.0.0 and historical audits while activating v1.1.0."""
    db_file = tmp_path / "migration.db"
    settings = Settings(environment="test", database_path=db_file, worker_enabled=False, log_level="WARNING")

    v1_path = Path(__file__).resolve().parents[1] / "app" / "rules" / "default_policy_v1.json"
    v1_policy = load_policy_from_file(v1_path)
    v1_1_policy = get_default_policy()
    assert v1_policy.version_tag == "v1.0.0"
    assert v1_1_policy.version_tag == "v1.1.0"

    # Boot on v1.0.0 and record a historical audit.
    with TestClient(create_app(settings=settings, policy_config=v1_policy)) as c1:
        r_old = c1.post(
            "/api/v1/audits",
            json=_call_payload("hist-call-1", "I guarantee loan approval today."),
        )
        assert r_old.status_code == 201
        old_audit_id = r_old.json()["audit_id"]
        assert r_old.json()["policy_version"] == "v1.0.0"

    # Upgrade/restart on v1.1.0 against the same existing SQLite database.
    with TestClient(create_app(settings=settings, policy_config=v1_1_policy)) as c2:
        r_new = c2.post(
            "/api/v1/audits",
            json=_call_payload("new-call-1", "Call +91 98765 43210 for assistance."),
        )
        assert r_new.status_code == 201
        new_data = r_new.json()
        assert new_data["policy_version"] == "v1.1.0"
        assert any(f["rule_id"] == "PII_PHONE" for f in new_data["findings"])

        # Historical audit remains intact and still reports v1.0.0.
        fetched_old = c2.get(f"/api/v1/audits/{old_audit_id}")
        assert fetched_old.status_code == 200
        assert fetched_old.json()["policy_version"] == "v1.0.0"

    with sqlite3.connect(db_file) as conn:
        versions = {
            row[0]: (row[1], row[2])
            for row in conn.execute(
                "SELECT version_tag, config_hash, is_active FROM policy_versions;"
            ).fetchall()
        }
        assert versions["v1.0.0"] == (v1_policy.config_hash(), 0)
        assert versions["v1.1.0"] == (v1_1_policy.config_hash(), 1)
        assert conn.execute("SELECT COUNT(*) FROM audit_runs;").fetchone()[0] == 2
