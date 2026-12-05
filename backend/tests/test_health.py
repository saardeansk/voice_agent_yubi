"""Tests for health endpoints, SQLite PRAGMAs, Swagger docs, and error handling."""

from fastapi.testclient import TestClient


def test_root_health_endpoint_healthy(client: TestClient) -> None:
    """GET /health verifies app liveness, SQLite WAL mode, FK enforcement, and schema readiness."""
    response = client.get("/health")
    assert response.status_code == 200
    assert "X-Request-ID" in response.headers

    payload = response.json()
    assert payload["status"] == "healthy"
    assert payload["service"] == "VoiceGuard AI"
    assert payload["environment"] == "test"

    db_info = payload["database"]
    assert db_info["connected"] is True
    assert db_info["journal_mode"].lower() == "wal"
    assert db_info["foreign_keys_enabled"] is True
    assert db_info["busy_timeout_ms"] == 5000
    assert db_info["schema_ready"] is True
    assert db_info["missing_tables"] == []


def test_versioned_health_endpoint_healthy(client: TestClient) -> None:
    """GET /api/v1/health returns the same healthy contract under the versioned API prefix."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "healthy"
    assert payload["database"]["schema_ready"] is True


def test_swagger_and_openapi_docs_available(client: TestClient) -> None:
    """Swagger UI and OpenAPI JSON schema are served with documented health endpoints."""
    docs_response = client.get("/docs")
    assert docs_response.status_code == 200
    assert "Swagger UI" in docs_response.text

    openapi_response = client.get("/openapi.json")
    assert openapi_response.status_code == 200
    openapi = openapi_response.json()
    assert openapi["info"]["title"] == "VoiceGuard AI"
    assert "/api/v1/health" in openapi["paths"]
    assert "/health" in openapi["paths"]


def test_unknown_route_returns_structured_404(client: TestClient) -> None:
    """Global HTTP exception handler returns structured JSON with request_id."""
    response = client.get("/api/v1/does-not-exist", headers={"X-Request-ID": "req-test-404"})
    assert response.status_code == 404
    assert response.headers["X-Request-ID"] == "req-test-404"
    body = response.json()
    assert body["error"] == "http_error"
    assert body["request_id"] == "req-test-404"
