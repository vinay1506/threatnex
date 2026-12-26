"""THREATNEX — health endpoint tests."""

from fastapi.testclient import TestClient


def test_health_returns_200(client: TestClient):
    """Health endpoint returns HTTP 200 when dependencies are healthy."""
    response = client.get("/health")
    assert response.status_code == 200


def test_health_response_contains_expected_status(client: TestClient):
    """Health response body contains the expected status field."""
    data = client.get("/health").json()
    assert data["status"] == "healthy"
    assert data["database"] == "healthy"


def test_root_endpoint(client: TestClient):
    """Root endpoint returns service identity without sensitive config."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "threatnex"
    assert data["status"] == "running"
    assert "version" in data
    # No database credentials or connection strings exposed.
    assert "database_url" not in data
    assert "password" not in str(data).lower()
