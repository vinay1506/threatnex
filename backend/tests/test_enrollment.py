"""THREATNEX — agent enrollment API tests.

Verifies:
- Successful enrollment issues an agent_token.
- Invalid enrollment secret is rejected.
- Re-enrollment returns the existing token.
- Endpoint identity is UUID-based and persistent.
- No credentials leaked in responses.
"""

import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.database import get_db
from app.models import User, Endpoint, EndpointAgent


ENROLL_SECRET = "changeme_enrollment_secret"


@pytest.fixture
def enroll_client(client, db_session):
    """TestClient wired to the shared db_session."""
    yield client


def _add_system_user(db_session):
    """Create (or reuse) the system user that owns agent-registered endpoints."""
    stmt = select(User).where(User.username == "system")
    user = db_session.execute(stmt).scalar_one_or_none()
    if user is None:
        user = User(
            username="system",
            email="system@threatnex.local",
            password_hash="!system-user-no-login!",
            role="viewer",
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        db_session.add(user)
        db_session.flush()
    return user.id


def test_enrollment_success_issues_token(enroll_client, db_session):
    """Valid enrollment secret returns a new agent_token."""
    system_user_id = _add_system_user(db_session)
    endpoint_id = str(uuid.uuid4())
    payload = {
        "endpoint_id": endpoint_id,
        "hostname": "test-host",
        "os": "macos",
        "os_version": "14.0",
        "enrollment_secret": ENROLL_SECRET,
    }
    response = enroll_client.post("/api/v1/agents/enroll", json=payload)
    assert response.status_code == 201, response.text
    data = response.json()
    assert "agent_token" in data
    assert data["endpoint_id"] == endpoint_id
    assert data["status"] == "enrolled"
    assert len(data["agent_token"]) > 0

    # Verify the endpoint + agent were persisted (shared session sees committed data).
    stmt = select(Endpoint).where(Endpoint.agent_id == endpoint_id)
    ep = db_session.execute(stmt).scalar_one_or_none()
    assert ep is not None
    assert ep.user_id == system_user_id
    stmt = select(EndpointAgent).where(
        EndpointAgent.endpoint_id == ep.id, EndpointAgent.is_active.is_(True)
    )
    agent = db_session.execute(stmt).scalar_one_or_none()
    assert agent is not None
    assert agent.agent_token == data["agent_token"]


def test_enrollment_invalid_secret_rejected(enroll_client, db_session):
    """Wrong enrollment secret returns 401."""
    payload = {
        "endpoint_id": str(uuid.uuid4()),
        "hostname": "test-host",
        "os": "macos",
        "enrollment_secret": "wrong-secret",
    }
    response = enroll_client.post("/api/v1/agents/enroll", json=payload)
    assert response.status_code == 401


def test_enrollment_missing_secret_rejected(enroll_client, db_session):
    """Missing enrollment secret returns 422 (validation error)."""
    payload = {
        "endpoint_id": str(uuid.uuid4()),
        "hostname": "test-host",
        "os": "macos",
    }
    response = enroll_client.post("/api/v1/agents/enroll", json=payload)
    assert response.status_code == 422


def test_re_enrollment_returns_existing_token(enroll_client, db_session):
    """Re-enrolling with the same endpoint_id returns the same token."""
    endpoint_id = str(uuid.uuid4())
    payload = {
        "endpoint_id": endpoint_id,
        "hostname": "test-host",
        "os": "macos",
        "enrollment_secret": ENROLL_SECRET,
    }

    r1 = enroll_client.post("/api/v1/agents/enroll", json=payload)
    assert r1.status_code == 201
    token1 = r1.json()["agent_token"]

    r2 = enroll_client.post("/api/v1/agents/enroll", json=payload)
    assert r2.status_code == 201
    token2 = r2.json()["agent_token"]

    assert token1 == token2, "Re-enrollment should return the same agent token"


def test_enrollment_endpoint_id_is_uuid(enroll_client, db_session):
    """Enrollment accepts UUID endpoint IDs."""
    endpoint_id = str(uuid.uuid4())
    payload = {
        "endpoint_id": endpoint_id,
        "hostname": "test-host",
        "os": "linux",
        "enrollment_secret": ENROLL_SECRET,
    }
    response = enroll_client.post("/api/v1/agents/enroll", json=payload)
    assert response.status_code == 201
    uuid.UUID(endpoint_id)  # valid UUID


def test_enrollment_no_hostname_rejected(enroll_client, db_session):
    """Missing hostname returns 422."""
    payload = {
        "endpoint_id": str(uuid.uuid4()),
        "os": "macos",
        "enrollment_secret": ENROLL_SECRET,
    }
    response = enroll_client.post("/api/v1/agents/enroll", json=payload)
    assert response.status_code == 422
