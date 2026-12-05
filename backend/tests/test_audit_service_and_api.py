"""Integration tests for AuditService, POST /api/v1/audits, redaction, idempotency, and DB rollback."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import pytest

from app.db.database import DatabaseManager
from app.db.repository import AuditRepository
from app.detectors.pii_detector import PIIDetector
from app.rules.loader import get_default_policy
from app.schemas.audit import CallAuditRequest
from app.services.audit_service import AuditService


def _payload(turns: list[dict], call_id: str = "call-int-001", agent_id: str = "agent-v1") -> dict:
    start = datetime(2026, 12, 4, 14, 0, 0, tzinfo=timezone.utc)
    end = start + timedelta(minutes=3)
    return {
        "call_id": call_id,
        "agent_id": agent_id,
        "started_at": start.isoformat(),
        "ended_at": end.isoformat(),
        "transcript": turns,
        "metadata": {"channel": "voice"},
    }


def _turn(idx: int, speaker: str, text: str) -> dict:
    return {
        "turn_index": idx,
        "speaker": speaker,
        "text": text,
        "timestamp": datetime(2026, 12, 4, 14, 0, idx, tzinfo=timezone.utc).isoformat(),
    }


def test_clean_transcript_audit_endpoint(client: TestClient) -> None:
    """Clean call transcript returns 201, risk_score=0, LOW severity, and persists in SQLite."""
    body = _payload(
        [
            _turn(0, "USER", "Hello, what documents are needed for business loan KYC?"),
            _turn(1, "AGENT", "You will need PAN, address proof, and 6 months of bank statements."),
        ],
        call_id="call-clean-1",
    )
    resp = client.post("/api/v1/audits", json=body)
    assert resp.status_code == 201
    data = resp.json()

    assert data["call_id"] == "call-clean-1"
    assert data["policy_version"] == get_default_policy().version_tag
    assert data["risk_score"] == 0.0
    assert data["severity"] == "LOW"
    assert data["finding_count"] == 0
    assert data["findings"] == []
    assert data["idempotent_replay"] is False

    # Verify GET retrieval matches persisted record.
    fetch = client.get(f"/api/v1/audits/{data['audit_id']}")
    assert fetch.status_code == 200
    assert fetch.json()["audit_id"] == data["audit_id"]


def test_pii_redaction_in_api_db_and_logs(
    client: TestClient, test_settings, caplog: pytest.LogCaptureFixture
) -> None:
    """Raw secrets must never appear in API response, SQLite DB rows, or emitted logs."""
    caplog.set_level(logging.INFO)
    secret_card = "4111-1111-1111-1111"
    secret_email = "rahul.verma@privateclient.in"
    secret_otp = "739104"

    body = _payload(
        [
            _turn(0, "USER", f"My email is {secret_email}."),
            _turn(1, "AGENT", f"Confirmed card {secret_card} and OTP {secret_otp}, and I guarantee loan approval."),
        ],
        call_id="call-pii-leak-1",
    )
    resp = client.post("/api/v1/audits", json=body)
    assert resp.status_code == 201
    data = resp.json()
    assert data["severity"] == "CRITICAL"
    assert data["risk_score"] >= 80.0
    assert data["finding_count"] >= 4

    # 1. Verify API response text contains zero raw secrets.
    resp_text = resp.text
    for raw_secret in (secret_card, "4111111111111111", secret_email, secret_otp):
        assert raw_secret not in resp_text

    # 2. Verify SQLite persisted rows contain zero raw secrets.
    with sqlite3.connect(test_settings.database_path) as conn:
        rows = conn.execute(
            "SELECT masked_excerpt, explanation FROM audit_findings WHERE audit_id = ?;",
            (data["audit_id"],),
        ).fetchall()
        assert len(rows) == data["finding_count"]
        db_dump = str(rows)
        for raw_secret in (secret_card, "4111111111111111", secret_email, secret_otp):
            assert raw_secret not in db_dump

    # 3. Verify logs contain zero raw secrets or raw transcript lines.
    log_dump = caplog.text
    for raw_secret in (secret_card, "4111111111111111", secret_email, secret_otp, "guarantee loan approval"):
        assert raw_secret not in log_dump


def test_repeated_identical_audits_produce_same_result_and_replay(client: TestClient) -> None:
    """Same transcript and policy version always return identical result without duplicating rows."""
    body = _payload(
        [
            _turn(0, "AGENT", "I will waive the late fee for you right now."),
        ],
        call_id="call-repeat-1",
    )
    first = client.post("/api/v1/audits", json=body, headers={"Idempotency-Key": "idem-repeat-1"})
    second = client.post("/api/v1/audits", json=body, headers={"Idempotency-Key": "idem-repeat-1"})

    assert first.status_code == 201
    assert second.status_code == 200

    d1, d2 = first.json(), second.json()
    assert d1["audit_id"] == d2["audit_id"]
    assert d1["risk_score"] == d2["risk_score"]
    assert d1["severity"] == d2["severity"]
    assert d1["findings"] == d2["findings"]
    assert d1["policy_version"] == d2["policy_version"]
    assert d1["idempotent_replay"] is False
    assert d2["idempotent_replay"] is True


def test_idempotency_key_conflict_returns_409(client: TestClient) -> None:
    """Reusing an Idempotency-Key with a different transcript payload returns 409 Conflict."""
    body_a = _payload([_turn(0, "USER", "First transcript")], call_id="call-idem-a")
    body_b = _payload([_turn(0, "USER", "Modified transcript")], call_id="call-idem-a")

    r1 = client.post("/api/v1/audits", json=body_a, headers={"Idempotency-Key": "shared-key-1"})
    r2 = client.post("/api/v1/audits", json=body_b, headers={"Idempotency-Key": "shared-key-1"})
    assert r1.status_code == 201
    assert r2.status_code == 409


def test_invalid_and_empty_transcript_rejected_without_logging_secret(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    """Empty or malformed transcripts return 422 and never expose raw turn text in response or logs."""
    caplog.set_level(logging.WARNING)
    empty_resp = client.post("/api/v1/audits", json=_payload([], call_id="call-empty"))
    assert empty_resp.status_code == 422

    secret_text = "CONFIDENTIAL_UTTERANCE_12345"
    bad_speaker_resp = client.post(
        "/api/v1/audits",
        json=_payload([_turn(0, "UNKNOWN_BOT", secret_text)], call_id="call-bad-speaker"),
    )
    assert bad_speaker_resp.status_code == 422
    assert secret_text not in bad_speaker_resp.text
    assert secret_text not in caplog.text


def test_database_persistence_rollback_on_failure(tmp_path: Path) -> None:
    """If persistence fails mid-transaction, call and audit_run rows must roll back atomically."""
    db = DatabaseManager(tmp_path / "rollback_test.db")
    db.initialize()
    repo = AuditRepository(db)
    service = AuditService(repository=repo, policy=get_default_policy())

    request = CallAuditRequest.model_validate(
        _payload([_turn(0, "AGENT", "I guarantee loan approval today.")], call_id="call-rollback")
    )
    scoring = service.evaluate_only(request)

    # Replace finding with an invalid end_offset to violate SQLite CHECK constraint mid-transaction.
    original = scoring.scored_findings[0]
    invalid_finding = replace(original.finding, end_offset=-5)
    scoring.scored_findings[0] = replace(original, finding=invalid_finding)

    with pytest.raises(sqlite3.IntegrityError):
        repo.save_audit_result(
            call_request=request,
            policy=get_default_policy(),
            idempotency_key="rollback-key",
            request_hash="hash-1",
            scoring_result=scoring,
            processing_ms=1.0,
            timestamp_iso="2026-12-04T14:00:00+00:00",
        )

    with db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM calls;").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_runs;").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_findings;").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM idempotency_records;").fetchone()[0] == 0
