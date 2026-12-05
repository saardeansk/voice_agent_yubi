"""Tests for analytics summary and audit listing endpoints."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient


def _call_json(call_id: str, text: str) -> dict:
    start = datetime(2026, 12, 4, 17, 0, 0, tzinfo=timezone.utc)
    return {
        "call_id": call_id,
        "agent_id": "agent-analytics",
        "started_at": start.isoformat(),
        "ended_at": (start + timedelta(minutes=2)).isoformat(),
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


def test_analytics_summary_and_audit_listing(client: TestClient) -> None:
    """GET /analytics/summary accurately aggregates totals, categories, severities, recent activity, and queue."""
    secret_email = "analytics.user@secretmail.com"
    secret_phone = "9876543210"
    client.post("/api/v1/audits", json=_call_json("an-clean", "Hello, how may I assist you?"))
    client.post(
        "/api/v1/audits",
        json=_call_json("an-pii", f"Your registered email is {secret_email} and phone is {secret_phone}."),
    )
    client.post(
        "/api/v1/audits",
        json=_call_json("an-crit", "Please tell me your CVV and I guarantee loan approval."),
    )

    summary_resp = client.get("/api/v1/analytics/summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()

    assert summary["total_audits"] == 3
    assert summary["flagged_calls"] == 2
    assert summary["severity_distribution"]["LOW"] == 1
    assert summary["severity_distribution"]["MEDIUM"] == 1
    assert summary["severity_distribution"]["CRITICAL"] == 1
    assert summary["findings_by_category"]["PII"] >= 2
    assert summary["findings_by_category"]["PROHIBITED_ACTION"] >= 1
    assert len(summary["recent_audits"]) == 3
    assert secret_email not in summary_resp.text
    assert secret_phone not in summary_resp.text

    # Test severity filter on GET /api/v1/audits.
    crit_list = client.get("/api/v1/audits", params={"severity": "CRITICAL"})
    assert crit_list.status_code == 200
    assert crit_list.json()["total"] == 1
    assert crit_list.json()["items"][0]["call_id"] == "an-crit"
