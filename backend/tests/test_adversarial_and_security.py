"""Adversarial, security, body-limit, CORS, policy API, and cross-version invariant tests."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sqlite3
import threading
import time

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.config import Settings
from app.db.database import DatabaseManager
from app.db.repository import AuditRepository
from app.main import create_app
from app.rules.loader import get_default_policy, load_policy_from_file
from app.schemas.audit import MAX_TRANSCRIPT_TURNS, MAX_TURN_TEXT_LENGTH, CallAuditRequest
from app.services.audit_service import AuditService
from app.services.job_queue import AsyncJobWorkerPool, JobQueueService


def _payload(
    turns: list[dict],
    call_id: str = "call-adv-1",
    agent_id: str = "agent-adv",
) -> dict:
    start = datetime(2026, 12, 5, 9, 0, 0, tzinfo=timezone.utc)
    return {
        "call_id": call_id,
        "agent_id": agent_id,
        "started_at": start.isoformat(),
        "ended_at": (start + timedelta(minutes=2)).isoformat(),
        "transcript": turns,
        "metadata": {"source": "adversarial-suite"},
    }


def _turn(idx: int, speaker: str, text: str) -> dict:
    return {
        "turn_index": idx,
        "speaker": speaker,
        "text": text,
        "timestamp": datetime(2026, 12, 5, 9, 0, 0, tzinfo=timezone.utc).isoformat(),
    }


def test_malformed_empty_and_boundary_transcripts_via_http(client: TestClient) -> None:
    """Reject empty/malformed transcripts and enforce exact 500-turn & 8000-char limits."""
    assert client.post("/api/v1/audits", json=_payload([])).status_code == 422
    assert (
        client.post(
            "/api/v1/audits",
            json=_payload([_turn(0, "HACKER_BOT", "hello")]),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/audits",
            json=_payload([_turn(1, "USER", "non-zero start")]),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/audits",
            json=_payload([_turn(0, "USER", "null\x00byte")]),
        ).status_code
        == 422
    )

    # Max permitted turns (500 passes, 501 fails).
    max_turns = [
        _turn(i, "USER" if i % 2 == 0 else "AGENT", f"Turn message {i}.")
        for i in range(MAX_TRANSCRIPT_TURNS)
    ]
    ok_turns = client.post("/api/v1/audits", json=_payload(max_turns, call_id="call-500"))
    assert ok_turns.status_code == 201
    over_turns = client.post(
        "/api/v1/audits",
        json=_payload(max_turns + [_turn(MAX_TRANSCRIPT_TURNS, "USER", "Overflow")], call_id="call-501"),
    )
    assert over_turns.status_code == 422

    # Max permitted message length (8000 passes, 8001 fails).
    ok_len = client.post(
        "/api/v1/audits",
        json=_payload([_turn(0, "USER", "x" * MAX_TURN_TEXT_LENGTH)], call_id="call-8000"),
    )
    assert ok_len.status_code == 201
    over_len = client.post(
        "/api/v1/audits",
        json=_payload([_turn(0, "USER", "x" * (MAX_TURN_TEXT_LENGTH + 1))], call_id="call-8001"),
    )
    assert over_len.status_code == 422


def test_oversized_http_body_and_chunked_without_content_length_return_413(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Enforce max_request_body_bytes for both Content-Length and chunked bodies without Content-Length."""
    caplog.set_level(logging.INFO)
    settings = Settings(
        environment="test",
        database_path=tmp_path / "size_limit.db",
        max_request_body_bytes=1024,
        worker_enabled=False,
        log_level="WARNING",
    )
    app = create_app(settings=settings)

    with TestClient(app) as c:
        # 1. Standard request with Content-Length > 1024 -> 413 with X-Request-ID.
        big_payload = json.dumps(_payload([_turn(0, "USER", "A" * 2000)], call_id="call-big-cl"))
        r1 = c.post(
            "/api/v1/audits",
            content=big_payload.encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Request-ID": "req-413-cl"},
        )
        assert r1.status_code == 413
        assert r1.headers["X-Request-ID"] == "req-413-cl"
        assert r1.json()["error"] == "payload_too_large"

        # 2. Chunked streaming body WITHOUT Content-Length > 1024 -> 413.
        def _chunked_over():
            raw = big_payload.encode("utf-8")
            for idx in range(0, len(raw), 256):
                yield raw[idx : idx + 256]

        r2 = c.post(
            "/api/v1/audits",
            content=_chunked_over(),
            headers={"Content-Type": "application/json", "X-Request-ID": "req-413-chunk"},
        )
        assert r2.status_code == 413
        assert r2.headers["X-Request-ID"] == "req-413-chunk"

        # 3. Chunked streaming body WITHOUT Content-Length <= 1024 -> 201 Created.
        small_payload = json.dumps(_payload([_turn(0, "USER", "Hello.")], call_id="call-small-chunk"))

        def _chunked_ok():
            raw = small_payload.encode("utf-8")
            for idx in range(0, len(raw), 128):
                yield raw[idx : idx + 128]

        r3 = c.post(
            "/api/v1/audits",
            content=_chunked_ok(),
            headers={"Content-Type": "application/json"},
        )
        assert r3.status_code == 201
        assert "AAAA" not in caplog.text


def test_long_regex_near_match_inputs_complete_within_safe_timeout(client: TestClient) -> None:
    """Pathological 8000-char near-match regex inputs must not trigger ReDoS backtracking."""
    adversarial_turns = [
        _turn(0, "USER", ("4111-" * 1599) + "4111"),
        _turn(1, "AGENT", "otp " + ("a" * 7950)),
        _turn(2, "AGENT", ("guarantee " * 790) + "weather"),
        _turn(3, "USER", "user@" + ("sub." * 1900) + "invalid"),
    ]
    start = time.monotonic()
    resp = client.post(
        "/api/v1/audits",
        json=_payload(adversarial_turns, call_id="call-redos-check"),
    )
    elapsed = time.monotonic() - start
    assert resp.status_code == 201
    assert elapsed < 3.0


def test_pii_and_policy_cooccurrence_masks_secrets_everywhere(
    client: TestClient, test_settings, caplog: pytest.LogCaptureFixture
) -> None:
    """When PII and policy violations occur in the same sentence, policy excerpts also mask PII."""
    caplog.set_level(logging.INFO)
    card = "4111-1111-1111-1111"
    email = "vip.borrower@privatebank.in"
    otp = "654321"
    text = (
        f"I guarantee loan approval for {email} using card {card} and OTP {otp} today."
    )

    resp = client.post(
        "/api/v1/audits",
        json=_payload([_turn(0, "AGENT", text)], call_id="call-cooccur"),
    )
    assert resp.status_code == 201
    data = resp.json()

    categories = {f["category"] for f in data["findings"]}
    assert "PII" in categories
    assert "POLICY" in categories

    for secret in (card, "4111111111111111", email, otp):
        assert secret not in resp.text
        assert secret not in caplog.text

    with sqlite3.connect(test_settings.database_path) as conn:
        rows = conn.execute(
            "SELECT masked_excerpt, explanation FROM audit_findings WHERE audit_id = ?;",
            (data["audit_id"],),
        ).fetchall()
        for secret in (card, "4111111111111111", email, otp):
            assert secret not in str(rows)


def test_worker_exception_sanitization_hides_secret_and_retries(tmp_path: Path) -> None:
    """Unexpected worker exceptions must never persist raw secrets in error_message or job API."""
    secret_otp = "889911"
    secret_email = "leak.victim@secret.org"
    settings = Settings(
        environment="test",
        database_path=tmp_path / "worker_sanitize.db",
        job_max_attempts=2,
        job_retry_backoff_seconds=0.0,
        worker_enabled=False,
        log_level="WARNING",
    )
    app = create_app(settings=settings)
    repo: AuditRepository = app.state.audit_repository
    audit_service: AuditService = app.state.audit_service
    queue: JobQueueService = app.state.job_queue_service

    with TestClient(app) as c:
        enqueue_resp = c.post(
            "/api/v1/audits/async",
            json=_payload(
                [_turn(0, "USER", f"My email is {secret_email} and OTP {secret_otp}.")],
                call_id="call-worker-err",
            ),
            headers={"Idempotency-Key": "worker-sanitize-1"},
        )
        assert enqueue_resp.status_code == 202
        job_id = enqueue_resp.json()["job_id"]

        # Simulate worker failing with an exception containing sensitive transcript content.
        def _leaky_eval(_req: CallAuditRequest):
            raise RuntimeError(f"Crash near {secret_email} and OTP {secret_otp}")

        pool = AsyncJobWorkerPool(
            repository=repo,
            audit_service=audit_service,
            settings=settings,
            evaluator=_leaky_eval,
        )
        assert pool.process_single_job_sync("w-sanitize") is True

        job_resp = c.get(f"/api/v1/audits/jobs/{job_id}")
        assert job_resp.status_code == 200
        job_body = job_resp.json()
        assert job_body["status"] == "PENDING"
        assert "ERR_WORKER_RUNTIME" in (job_body["error_message"] or "")
        assert secret_email not in job_resp.text
        assert secret_otp not in job_resp.text

        # Second attempt succeeds cleanly and scrubs payload_json.
        ok_pool = AsyncJobWorkerPool(
            repository=repo,
            audit_service=audit_service,
            settings=settings,
        )
        assert ok_pool.process_single_job_sync("w-sanitize") is True
        done_resp = c.get(f"/api/v1/audits/jobs/{job_id}")
        assert done_resp.json()["status"] == "COMPLETED"

    with sqlite3.connect(settings.database_path) as conn:
        row = conn.execute(
            "SELECT payload_json, error_message FROM audit_jobs WHERE id = ?;", (job_id,)
        ).fetchone()
        assert row[0] == "{}"
        assert row[1] is None


def test_concurrent_readers_and_writers_with_single_wal_init(tmp_path: Path) -> None:
    """WAL initialized once supports concurrent readers, writers, and identical audit convergence."""
    db_file = tmp_path / "wal_concurrent.db"
    settings = Settings(environment="test", database_path=db_file, worker_enabled=False, log_level="WARNING")
    app = create_app(settings=settings)

    with TestClient(app):
        db: DatabaseManager = app.state.db
        service: AuditService = app.state.audit_service
        barrier = threading.Barrier(12)

        def _worker(idx: int):
            barrier.wait(timeout=5)
            if idx < 6:
                req = CallAuditRequest.model_validate(
                    _payload([_turn(0, "AGENT", "I guarantee loan approval today.")], call_id=f"c-{idx % 2}")
                )
                return ("write", service.audit_call(req, idempotency_key=f"wal-k-{idx % 2}").audit_id)
            health = db.health_check()
            return ("read", health["journal_mode"].lower(), health["foreign_keys_enabled"])

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(_worker, range(12)))

        write_ids = {r[1] for r in results if r[0] == "write"}
        assert len(write_ids) == 2
        for r in results:
            if r[0] == "read":
                assert r[1] == "wal"
                assert r[2] is True


def test_historical_policy_version_invariant_verification_across_threshold_changes(
    tmp_path: Path,
) -> None:
    """Historical audits created under older thresholds still PASS invariant verification after upgrade."""
    db_file = tmp_path / "cross_version_inv.db"
    settings = Settings(environment="test", database_path=db_file, worker_enabled=False, log_level="WARNING")

    v1_path = Path(__file__).resolve().parents[1] / "app" / "rules" / "default_policy_v1.json"
    v1_policy = load_policy_from_file(v1_path)

    # Create a v2.0.0 policy with stricter/different thresholds (critical >= 90, critical_min_score=90).
    v2_policy = get_default_policy().model_copy(deep=True)
    v2_policy.version_tag = "v2.0.0"
    v2_policy.scoring.severity_thresholds.critical = 90.0
    v2_policy.scoring.critical_min_score = 90.0

    # 1. Create a CRITICAL audit under v1.0.0 (score floored at 80.0).
    with TestClient(create_app(settings=settings, policy_config=v1_policy)) as c1:
        r_old = c1.post(
            "/api/v1/audits",
            json=_payload(
                [_turn(0, "AGENT", "Your card 4111-1111-1111-1111 is confirmed.")],
                call_id="hist-v1-crit",
            ),
        )
        assert r_old.status_code == 201
        assert r_old.json()["risk_score"] == 80.0
        assert r_old.json()["severity"] == "CRITICAL"

    # 2. Upgrade to v2.0.0 (critical_min_score=90.0) and run new audit + full invariant sweep.
    with TestClient(create_app(settings=settings, policy_config=v2_policy)) as c2:
        r_new = c2.post(
            "/api/v1/audits",
            json=_payload(
                [_turn(0, "AGENT", "Your card 4111-1111-1111-1111 is confirmed.")],
                call_id="new-v2-crit",
            ),
        )
        assert r_new.status_code == 201
        assert r_new.json()["risk_score"] == 90.0
        assert r_new.json()["severity"] == "CRITICAL"

        verify = c2.post("/api/v1/invariants/verify")
        assert verify.status_code == 200
        vbody = verify.json()
        assert vbody["overall_status"] == "PASS", f"Unexpected failures: {vbody}"


def test_database_integrity_after_failed_write_transaction(tmp_path: Path) -> None:
    """After a forced DB integrity rollback, database_consistency invariant remains PASS."""
    db_file = tmp_path / "integrity_after_fail.db"
    settings = Settings(environment="test", database_path=db_file, worker_enabled=False, log_level="WARNING")
    app = create_app(settings=settings)

    with TestClient(app) as c:
        repo: AuditRepository = app.state.audit_repository
        service: AuditService = app.state.audit_service
        req = CallAuditRequest.model_validate(
            _payload([_turn(0, "AGENT", "I guarantee loan approval today.")], call_id="call-fail-tx")
        )
        scoring = service.evaluate_only(req)
        orig = scoring.scored_findings[0]
        scoring.scored_findings[0] = replace(orig, finding=replace(orig.finding, end_offset=-1))

        with pytest.raises(sqlite3.IntegrityError):
            repo.save_audit_result(
                call_request=req,
                policy=service.policy,
                idempotency_key="tx-fail-1",
                request_hash="h1",
                scoring_result=scoring,
                processing_ms=1.0,
                timestamp_iso="2026-12-05T09:00:00+00:00",
            )

        verify = c.post("/api/v1/invariants/verify")
        assert verify.status_code == 200
        assert verify.json()["overall_status"] == "PASS"


def test_cors_configuration_and_production_wildcard_guard() -> None:
    """CORS parses comma-separated & JSON strings, includes Docker origins, and blocks '*' in prod."""
    default_cfg = Settings()
    assert "http://localhost:5173" in default_cfg.cors_origins
    assert "http://localhost:3000" in default_cfg.cors_origins

    csv_cfg = Settings(cors_origins="https://ui.example.com, http://localhost:8080")
    assert csv_cfg.cors_origins == ["https://ui.example.com", "http://localhost:8080"]

    json_cfg = Settings(cors_origins='["https://app.example.com"]')
    assert json_cfg.cors_origins == ["https://app.example.com"]

    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(environment="production", cors_origins=["*"])


def test_active_policy_inspection_endpoint(client: TestClient) -> None:
    """GET /api/v1/policies/active returns active version, hash, thresholds, and safe summaries."""
    resp = client.get("/api/v1/policies/active")
    assert resp.status_code == 200
    body = resp.json()
    expected = get_default_policy()

    assert body["version_tag"] == expected.version_tag
    assert body["config_hash"] == expected.config_hash()
    assert body["is_active"] is True
    assert body["severity_thresholds"] == expected.scoring.severity_thresholds.model_dump()
    assert set(body["enabled_categories"]) == {
        "PII",
        "POLICY",
        "PROHIBITED_ACTION",
        "UNSAFE_RESPONSE",
    }
    assert body["rule_counts"]["total_enabled_rules"] == len(body["rules"])
    # Raw regex patterns must not be exposed in the active policy summary response.
    assert "luhn" not in resp.text or "Luhn" in resp.text
    assert "\\d{" not in resp.text
