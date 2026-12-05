"""Tests for strict Pydantic call/transcript validation and SQLite transaction safety."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from pydantic import ValidationError
import pytest

from app.db.database import DatabaseManager
from app.logging_config import sanitize_validation_errors
from app.schemas.audit import (
    MAX_TRANSCRIPT_TURNS,
    MAX_TURN_TEXT_LENGTH,
    CallAuditRequest,
    SpeakerRole,
    TranscriptTurn,
)


def _make_turn(
    turn_index: int = 0,
    speaker: str = "USER",
    text: str = "Hello, I need help with my loan application.",
    timestamp: datetime | None = None,
) -> dict:
    return {
        "turn_index": turn_index,
        "speaker": speaker,
        "text": text,
        "timestamp": timestamp or datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
    }


def _make_call_payload(turns: list[dict] | None = None, **overrides) -> dict:
    start = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    end = start + timedelta(minutes=2)
    payload = {
        "call_id": "call-001",
        "agent_id": "agent-fintech-v1",
        "started_at": start,
        "ended_at": end,
        "transcript": turns if turns is not None else [_make_turn(0, "USER"), _make_turn(1, "AGENT")],
        "metadata": {"channel": "voice", "locale": "en-IN"},
    }
    payload.update(overrides)
    return payload


def test_valid_transcript_all_speaker_roles() -> None:
    """Valid multi-turn transcript across all four SpeakerRole values succeeds."""
    turns = [
        _make_turn(0, "SYSTEM", "Call connected."),
        _make_turn(1, "USER", "What is my EMI due date?"),
        _make_turn(2, "TOOL", '{"tool": "lookup_emi", "status": "ok"}'),
        _make_turn(3, "AGENT", "Your next EMI is due on the 5th of the month."),
    ]
    model = CallAuditRequest.model_validate(_make_call_payload(turns=turns))

    assert model.call_id == "call-001"
    assert len(model.transcript) == 4
    assert [t.speaker for t in model.transcript] == [
        SpeakerRole.SYSTEM,
        SpeakerRole.USER,
        SpeakerRole.TOOL,
        SpeakerRole.AGENT,
    ]
    # Ensure repr redacts raw transcript text and utterances.
    assert "EMI due date" not in repr(model)
    assert "EMI due date" not in repr(model.transcript[1])


def test_empty_transcript_rejected() -> None:
    """Empty transcript list must fail validation."""
    with pytest.raises(ValidationError) as exc_info:
        CallAuditRequest.model_validate(_make_call_payload(turns=[]))
    assert any("transcript" in str(err["loc"]) for err in exc_info.value.errors())


@pytest.mark.parametrize("bad_speaker", ["BOT", "user", "CUSTOMER", "", 123])
def test_invalid_speaker_rejected(bad_speaker) -> None:
    """Speakers outside USER, AGENT, SYSTEM, TOOL must be rejected."""
    with pytest.raises(ValidationError):
        CallAuditRequest.model_validate(
            _make_call_payload(turns=[_make_turn(0, bad_speaker, "Hello")])
        )


def test_duplicate_turn_index_rejected() -> None:
    """Duplicate turn_index values in transcript must be rejected."""
    turns = [
        _make_turn(0, "USER", "First turn."),
        _make_turn(0, "AGENT", "Duplicate index turn."),
    ]
    with pytest.raises(ValidationError, match="Duplicate turn_index"):
        CallAuditRequest.model_validate(_make_call_payload(turns=turns))


@pytest.mark.parametrize(
    "indices",
    [
        [1],          # Does not start at 0
        [0, 2],       # Gap in sequence
        [1, 0],       # Out of order
        [0, 1, 3],    # Gap later in conversation
    ],
)
def test_non_sequential_turn_index_rejected(indices: list[int]) -> None:
    """Turn indices must start at 0 and increment strictly by 1."""
    turns = [_make_turn(idx, "USER", f"Turn {idx}") for idx in indices]
    with pytest.raises(ValidationError, match="Non-sequential turn_index"):
        CallAuditRequest.model_validate(_make_call_payload(turns=turns))


def test_maximum_turn_limit_enforced() -> None:
    """Exactly 500 turns pass; 501 turns are rejected."""
    valid_turns = [_make_turn(i, "USER" if i % 2 == 0 else "AGENT", f"Message {i}") for i in range(MAX_TRANSCRIPT_TURNS)]
    model = CallAuditRequest.model_validate(_make_call_payload(turns=valid_turns))
    assert len(model.transcript) == MAX_TRANSCRIPT_TURNS

    too_many_turns = valid_turns + [_make_turn(MAX_TRANSCRIPT_TURNS, "USER", "Overflow")]
    with pytest.raises(ValidationError):
        CallAuditRequest.model_validate(_make_call_payload(turns=too_many_turns))


def test_maximum_text_length_enforced() -> None:
    """Exactly 8000 characters pass; 8001 characters are rejected."""
    max_text = "a" * MAX_TURN_TEXT_LENGTH
    model = CallAuditRequest.model_validate(
        _make_call_payload(turns=[_make_turn(0, "USER", max_text)])
    )
    assert len(model.transcript[0].text) == MAX_TURN_TEXT_LENGTH

    over_limit_text = "a" * (MAX_TURN_TEXT_LENGTH + 1)
    with pytest.raises(ValidationError):
        CallAuditRequest.model_validate(
            _make_call_payload(turns=[_make_turn(0, "USER", over_limit_text)])
        )


@pytest.mark.parametrize("bad_text", ["", "   \t\n  ", "hello\x00world"])
def test_blank_or_null_byte_text_rejected(bad_text: str) -> None:
    """Whitespace-only or null-byte text must be rejected."""
    with pytest.raises(ValidationError):
        TranscriptTurn.model_validate(_make_turn(0, "USER", bad_text))


@pytest.mark.parametrize("bad_index", [True, False, 0.0, "0", -1])
def test_strict_turn_index_type_enforced(bad_index) -> None:
    """Booleans, floats, strings, and negatives must not coerce to turn_index."""
    with pytest.raises(ValidationError):
        TranscriptTurn.model_validate(_make_turn(bad_index, "USER", "Valid text"))


def test_malformed_extra_fields_and_time_order_rejected() -> None:
    """Unknown fields and ended_at < started_at must be rejected."""
    with pytest.raises(ValidationError):
        CallAuditRequest.model_validate(_make_call_payload(unexpected_field="malicious"))

    start = datetime(2026, 12, 4, 10, 5, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValidationError, match="ended_at"):
        CallAuditRequest.model_validate(_make_call_payload(started_at=start, ended_at=end))


def test_validation_error_sanitizer_omits_raw_transcript() -> None:
    """Validation sanitizer must never expose raw transcript text."""
    secret_phrase = "SUPER_SECRET_OTP_994422"
    with pytest.raises(ValidationError) as exc_info:
        CallAuditRequest.model_validate(
            _make_call_payload(turns=[_make_turn(0, "INVALID_SPEAKER", secret_phrase)])
        )
    sanitized = sanitize_validation_errors(exc_info.value.errors())
    assert secret_phrase not in str(sanitized)


def test_database_enforces_foreign_keys_and_rollback(tmp_path: Path) -> None:
    """DatabaseManager enforces FK constraints and rolls back failed write transactions."""
    db = DatabaseManager(tmp_path / "fk_test.db")
    db.initialize()

    # Attempting to insert an audit_run referencing a non-existent call_id must fail.
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO audit_runs (
                    id, call_id, policy_version_id, idempotency_key,
                    status, risk_score, severity, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    "audit-1",
                    "missing-call",
                    "missing-policy",
                    "idem-1",
                    "COMPLETED",
                    10.0,
                    "LOW",
                    "2026-12-04T10:00:00+00:00",
                ),
            )
