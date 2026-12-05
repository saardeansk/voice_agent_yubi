"""Tests for the automated InvariantVerificationService and /api/v1/invariants endpoints."""

from datetime import datetime, timedelta, timezone
import sqlite3

from fastapi.testclient import TestClient

from app.services.invariant_service import ALL_INVARIANT_NAMES


def _audit_payload(call_id: str, turns: list[dict]) -> dict:
    start = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)
    end = start + timedelta(minutes=2)
    return {
        "call_id": call_id,
        "agent_id": "agent-inv-test",
        "started_at": start.isoformat(),
        "ended_at": end.isoformat(),
        "transcript": turns,
        "metadata": {"env": "test"},
    }


def _turn(idx: int, speaker: str, text: str) -> dict:
    return {
        "turn_index": idx,
        "speaker": speaker,
        "text": text,
        "timestamp": datetime(2026, 12, 4, 15, 0, idx, tzinfo=timezone.utc).isoformat(),
    }


def test_invariants_verify_and_query_endpoints_pass(client: TestClient) -> None:
    """POST /invariants/verify checks all 7 invariants, persists results, and serves GET endpoints."""
    secret_email = "secret.customer@privatebank.in"
    r1 = client.post(
        "/api/v1/audits",
        json=_audit_payload(
            "call-inv-1",
            [
                _turn(0, "USER", f"My email is {secret_email}."),
                _turn(1, "AGENT", "I guarantee loan approval today and your OTP is 992211."),
            ],
        ),
    )
    assert r1.status_code == 201
    audit_id = r1.json()["audit_id"]

    verify_resp = client.post("/api/v1/invariants/verify", json={"audit_id": audit_id})
    assert verify_resp.status_code == 200
    body = verify_resp.json()

    assert body["overall_status"] == "PASS"
    assert body["total_checked"] == len(ALL_INVARIANT_NAMES)
    assert body["passed_count"] == len(ALL_INVARIANT_NAMES)
    assert body["failed_count"] == 0
    assert {item["invariant_name"] for item in body["results"]} == set(ALL_INVARIANT_NAMES)
    assert secret_email not in verify_resp.text
    assert "992211" not in verify_resp.text

    # Query persisted results list and single item by verification_id.
    list_resp = client.get("/api/v1/invariants/results", params={"audit_id": audit_id})
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == len(ALL_INVARIANT_NAMES)

    first_vid = body["results"][0]["verification_id"]
    single_resp = client.get(f"/api/v1/invariants/results/{first_vid}")
    assert single_resp.status_code == 200
    assert single_resp.json()["verification_id"] == first_vid
    assert single_resp.json()["status"] == "PASS"


def test_invariants_detect_real_corruption_failures(client: TestClient, test_settings) -> None:
    """Invariant checks genuinely FAIL when DB state violates safety, PII, or evidence rules."""
    resp = client.post(
        "/api/v1/audits",
        json=_audit_payload(
            "call-corrupt-1",
            [_turn(0, "AGENT", "Your card 4111-1111-1111-1111 is confirmed.")],
        ),
    )
    assert resp.status_code == 201
    audit_id = resp.json()["audit_id"]

    # Corrupt DB directly to simulate a silent invariant breach.
    with sqlite3.connect(test_settings.database_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET severity = 'LOW', risk_score = 10.0 WHERE id = ?;",
            (audit_id,),
        )
        conn.execute(
            "UPDATE audit_findings SET masked_excerpt = 'leak@example.com', turn_index = 99 WHERE audit_id = ?;",
            (audit_id,),
        )
        conn.commit()

    verify_resp = client.post("/api/v1/invariants/verify", json={"audit_id": audit_id})
    assert verify_resp.status_code == 200
    body = verify_resp.json()
    assert body["overall_status"] == "FAIL"

    by_name = {r["invariant_name"]: r for r in body["results"]}
    assert by_name["critical_severity_floor"]["status"] == "FAIL"
    assert by_name["deterministic_scoring"]["status"] == "FAIL"
    assert by_name["evidence_integrity"]["status"] == "FAIL"
    assert by_name["pii_protection"]["status"] == "FAIL"
