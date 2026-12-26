"""THREATNEX — file.detected event ingestion API tests.

Verifies:
- Valid event accepted (201) and persisted to file_events.
- Duplicate event_id returns 200, no duplicate record (idempotency).
- Invalid event (bad event_type, bad UUID, path traversal) rejected (400).
- Missing/invalid auth token rejected (401).
- Event endpoint_id mismatch with agent token rejected (403).
- No credentials leaked in responses.
"""

import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.database import get_db
from app.models import User, Endpoint, EndpointAgent, FileEvent
from tests.conftest import TestingSessionLocal, test_engine

VALID_EVENT_TEMPLATE = {
    "event_id": str(uuid.uuid4()),
    "event_type": "file.detected.v1",
    "version": "1.0",
    "timestamp": "2026-12-26T12:34:56Z",
    "source": "endpoint_agent",
    "file_path": "/tmp/threatnex/test_file.txt",
    "file_name": "test_file.txt",
    "file_size": 1234,
    "file_type": "text/plain",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "created_at": "2026-12-26T12:34:50Z",
    "modified_at": "2026-12-26T12:34:50Z",
}


@pytest.fixture
def events_client(client, db_session):
    """TestClient wired to the shared db_session."""
    yield client


def _setup_enrolled_agent(db_session):
    """Create system user, endpoint, agent. Return (token, endpoint_uuid)."""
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

    endpoint_uuid = str(uuid.uuid4())
    endpoint = Endpoint(
        user_id=user.id,
        hostname="test-host",
        os="macos",
        agent_id=endpoint_uuid,
        status="online",
        last_seen_at=datetime.now(timezone.utc),
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(endpoint)
    db_session.flush()

    token = f"agent-token-{uuid.uuid4().hex[:16]}"
    agent = EndpointAgent(
        endpoint_id=endpoint.id,
        agent_token=token,
        is_active=True,
        installed_at=datetime.now(timezone.utc),
    )
    db_session.add(agent)
    db_session.flush()
    return token, endpoint_uuid


def test_valid_event_accepted_and_persisted(events_client, db_session):
    """A valid file.detected.v1 event returns 201 and creates a file_events row."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(uuid.uuid4())
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token

    response = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["status"] == "accepted"
    assert data["event_id"] == event["event_id"]

    # Verify persisted in the database (shared session sees committed data).
    stmt = select(FileEvent).where(FileEvent.event_id == event["event_id"])
    row = db_session.execute(stmt).scalar_one_or_none()
    assert row is not None
    assert row.file_name == "test_file.txt"
    assert row.sha256 == event["sha256"]
    assert row.status == "pending"


def test_duplicate_event_id_no_duplicate_record(events_client, db_session):
    """Submitting the same event_id twice returns 200 and creates one record."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = str(uuid.uuid4())
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = event_id
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token

    r1 = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r1.status_code == 201, r1.text

    # Verify the row exists in the database before the second submission.
    stmt = select(FileEvent).where(FileEvent.event_id == event["event_id"])
    existing_after_first = db_session.execute(stmt).scalar_one_or_none()
    assert existing_after_first is not None, "First submission should have persisted a row"

    r2 = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r2.status_code == 200
    assert r2.json()["status"] == "duplicate"

    # Verify only one row exists.
    stmt = select(FileEvent).where(FileEvent.event_id == event_id)
    rows = db_session.execute(stmt).scalars().all()
    assert len(rows) == 1


def test_invalid_event_type_rejected(events_client, db_session):
    """Wrong event_type returns 400."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(uuid.uuid4())
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token
    event["event_type"] = "file.analyzed.v1"

    response = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 422


def test_invalid_event_id_uuid_rejected(events_client, db_session):
    """Non-UUID event_id returns 422 (Pydantic validation error)."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = "not-a-uuid"
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token

    response = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 422


def test_path_traversal_rejected(events_client, db_session):
    """Path traversal in file_path returns 422 (Pydantic validation error)."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(uuid.uuid4())
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token
    event["file_path"] = "/etc/../secret/file.txt"

    response = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 422


def test_missing_auth_header_rejected(events_client, db_session):
    """No Authorization header returns 401."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(uuid.uuid4())
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token
    response = events_client.post("/api/v1/events/file.detected", json=event)
    assert response.status_code == 401


def test_invalid_token_rejected(events_client, db_session):
    """Invalid agent token returns 401."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(uuid.uuid4())
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token
    response = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": "Bearer invalid-token"},
    )
    assert response.status_code == 401


def test_endpoint_id_mismatch_rejected(events_client, db_session):
    """Event endpoint_id not matching the agent's endpoint returns 403."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(uuid.uuid4())
    event["endpoint_id"] = str(uuid.uuid4())  # different endpoint
    event["agent_id"] = token

    response = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 403


def test_no_credentials_in_response(events_client, db_session):
    """Response never contains the agent token or database details."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(uuid.uuid4())
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token

    response = events_client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    body = response.text
    assert token not in body
    assert "password" not in body.lower()
    assert "database_url" not in body.lower()
    assert "postgresql" not in body.lower()


def test_event_submission_is_committed_not_just_flushed():
    """
    Regression test: ingest_file_detected must commit the transaction so the
    row survives outside the request-scoped session.

    The client's session teardown rolls back (a request session that never
    commits). Only an explicit db.commit() inside the route persists data
    where an independent session can observe it. This catches the live
    defect where file_events rows were flushed but rolled back after the
    request, returning 201 while persisting nothing.
    """
    rollback_factory = sessionmaker(bind=test_engine)

    def override_get_db():
        db = rollback_factory()
        try:
            yield db
        finally:
            db.rollback()
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        client = TestClient(app)

        # Enroll an agent through the API (enrollment commits itself).
        enroll_response = client.post(
            "/api/v1/agents/enroll",
            json={
                "endpoint_id": str(uuid.uuid4()),
                "hostname": "commit-regression-host",
                "os": "macos",
                "os_version": "25.6.0",
                "enrollment_secret": "changeme_enrollment_secret",
            },
        )
        assert enroll_response.status_code == 201, enroll_response.text
        token = enroll_response.json()["agent_token"]
        endpoint_uuid = enroll_response.json()["endpoint_id"]

        event = dict(VALID_EVENT_TEMPLATE)
        event["event_id"] = str(uuid.uuid4())
        event["endpoint_id"] = endpoint_uuid
        event["agent_id"] = token

        response = client.post(
            "/api/v1/events/file.detected",
            json=event,
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 201, response.text
        submitted_event_id = event["event_id"]
    finally:
        app.dependency_overrides.clear()

    # Independent observer session: the row is visible only if the route
    # committed it; a flush-only write was rolled back with the request.
    observer = TestingSessionLocal(bind=test_engine)
    try:
        stmt = select(FileEvent).where(FileEvent.event_id == submitted_event_id)
        row = observer.execute(stmt).scalar_one_or_none()
        assert row is not None, "Event row was flushed but not committed"
        assert row.file_name == "test_file.txt"
        assert row.status == "pending"
    finally:
        observer.close()
