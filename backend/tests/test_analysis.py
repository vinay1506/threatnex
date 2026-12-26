"""THREATNEX — file analysis API tests (Phase 3).

Verifies:
- Valid analysis submission accepted (201) and persisted to analysis_results.
- Backend is authoritative: agent-supplied indicators/score are not trusted.
- Unknown event / SHA-256 mismatch rejected (400).
- Cross-endpoint submission rejected.
- Missing/invalid auth token rejected (401).
- Idempotency: one analysis per file event.
- GET /analysis/{analysis_id} retrieval + ownership (403 for other agents).
- GET /analysis/hash/{sha256} history.
- Commit regression: explicit db.commit() not just flush.
- Detection rules and scoring unit tests.
"""

import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.database import get_db
from app.models import (
    User,
    Endpoint,
    EndpointAgent,
    FileEvent,
    AnalysisResult,
)
from app.services.detector import evaluate, score_to_classification
from tests.conftest import TestingSessionLocal, test_engine
from tests.test_events import _setup_enrolled_agent  # shared helper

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

ANALYSIS_TEMPLATE = {
    "event_id": str(uuid.uuid4()),
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "file_type": "PE32 executable",
    "file_type_mime": "application/x-dosexec",
    "file_type_category": "executable",
    "file_size": 123456,
    "extension": "txt",
    "entropy": 7.5,
    "file_name": "report.txt",
    "file_path": "/tmp/threatnex/report.txt",
    "indicators": [],
}


def _create_event(client, token, endpoint_uuid, event_id=None, sha256=None):
    """Ingest a file.detected.v1 event and return its event_id."""
    event = dict(VALID_EVENT_TEMPLATE)
    event["event_id"] = str(event_id or uuid.uuid4())
    event["endpoint_id"] = endpoint_uuid
    event["agent_id"] = token
    if sha256 is not None:
        event["sha256"] = sha256
    response = client.post(
        "/api/v1/events/file.detected",
        json=event,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 201, response.text
    return event["event_id"]


def _submit_analysis(client, token, event_id, sha256=None, overrides=None):
    """Submit analysis features; return the response."""
    request = dict(ANALYSIS_TEMPLATE)
    request["event_id"] = str(event_id)
    if sha256 is not None:
        request["sha256"] = sha256
    if overrides:
        request.update(overrides)
    return client.post(
        "/api/v1/analysis/submit",
        json=request,
        headers={"Authorization": f"Bearer {token}"},
    )


# ---------------------------------------------------------------------------
# API-level tests
# ---------------------------------------------------------------------------

def test_valid_analysis_submission_accepted_and_persisted(client, db_session):
    """A valid submission returns 201 and creates an analysis_results row."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token, endpoint_uuid)

    response = _submit_analysis(client, token, event_id)
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["status"] == "completed"
    assert data["sha256"] == ANALYSIS_TEMPLATE["sha256"]
    assert data["file_type"] == "PE32 executable"
    assert data["file_type_category"] == "executable"
    # backend-authoritative score: extension mismatch (35) + high entropy (20)
    # + suspicious location (15) = 70 -> high
    assert data["score"] == 70, data
    assert data["overall_risk"] == "high"
    assert data["rule_ids"] == [
        "EXTENSION_MISMATCH",
        "HIGH_ENTROPY_EXECUTABLE",
        "SUSPICIOUS_LOCATION",
    ], data["rule_ids"]

    stmt = select(AnalysisResult).join(FileEvent).where(
        FileEvent.event_id == event_id
    )
    row = db_session.execute(stmt).scalar_one_or_none()
    assert row is not None
    assert row.sha256 == ANALYSIS_TEMPLATE["sha256"].lower()
    assert row.overall_risk == "high"
    # File event status updated to analyzed.
    stmt = select(FileEvent).where(FileEvent.event_id == event_id)
    file_event = db_session.execute(stmt).scalar_one()
    assert file_event.status == "analyzed"


def test_agent_score_is_not_trusted(client, db_session):
    """Agent-supplied indicators/score are ignored; backend recomputes."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token, endpoint_uuid)

    response = _submit_analysis(
        client,
        token,
        event_id,
        overrides={
            # Agent claims a bogus max score via advisory indicators.
            "indicators": [
                {
                    "rule_id": "AGENT_CLAIMED_CRITICAL",
                    "name": "Agent claimed this",
                    "description": "advisory",
                    "severity": "critical",
                    "score_contribution": 99,
                }
            ],
            "entropy": None,  # remove entropy indicator
        },
    )
    assert response.status_code == 201, response.text
    data = response.json()
    # Backend recomputed: extension mismatch (35) + suspicious location (15) = 50.
    assert data["score"] == 50, data
    assert data["overall_risk"] == "high"
    assert "AGENT_CLAIMED_CRITICAL" not in data["rule_ids"], data["rule_ids"]


def test_unknown_event_rejected(client, db_session):
    """Referencing a nonexistent event_id returns 400."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    response = _submit_analysis(client, token, str(uuid.uuid4()))
    assert response.status_code == 400, response.text


def test_sha256_mismatch_rejected(client, db_session):
    """Submitted SHA-256 differing from the file event's hash returns 400."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(
        client, token, endpoint_uuid, sha256="a" * 64
    )
    response = _submit_analysis(client, token, event_id)
    assert response.status_code == 400, response.text


def test_cross_endpoint_submission_rejected(client, db_session):
    """Submitting analysis for another endpoint's event returns 400."""
    token_a, endpoint_uuid_a = _setup_enrolled_agent(db_session)
    token_b, endpoint_uuid_b = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token_a, endpoint_uuid_a)
    response = _submit_analysis(client, token_b, event_id)
    assert response.status_code == 400, response.text


def test_missing_auth_header_rejected(client, db_session):
    """No Authorization header returns 401."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token, endpoint_uuid)
    response = client.post(
        "/api/v1/analysis/submit",
        json=dict(ANALYSIS_TEMPLATE, event_id=event_id),
    )
    assert response.status_code == 401


def test_invalid_token_rejected(client, db_session):
    """Invalid agent token returns 401."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token, endpoint_uuid)
    request = dict(ANALYSIS_TEMPLATE, event_id=event_id)
    response = client.post(
        "/api/v1/analysis/submit",
        json=request,
        headers={"Authorization": "Bearer invalid-token"},
    )
    assert response.status_code == 401


def test_idempotency_one_analysis_per_file_event(client, db_session):
    """Submitting twice for the same event yields one analysis row."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token, endpoint_uuid)

    r1 = _submit_analysis(client, token, event_id)
    assert r1.status_code == 201, r1.text
    analysis_id_1 = r1.json()["analysis_id"]

    r2 = _submit_analysis(client, token, event_id)
    assert r2.status_code == 201, r2.text
    assert r2.json()["analysis_id"] == analysis_id_1

    stmt = select(AnalysisResult).join(FileEvent).where(
        FileEvent.event_id == event_id
    )
    rows = db_session.execute(stmt).scalars().all()
    assert len(rows) == 1


def test_get_analysis_by_id(client, db_session):
    """GET /api/v1/analysis/{analysis_id} returns the persisted analysis."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token, endpoint_uuid)
    submit_response = _submit_analysis(client, token, event_id)
    analysis_id = submit_response.json()["analysis_id"]

    response = client.get(
        f"/api/v1/analysis/{analysis_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["analysis_id"] == analysis_id
    assert data["event_id"] == event_id
    assert data["score"] == 70
    assert data["overall_risk"] == "high"


def test_get_analysis_cross_endpoint_forbidden(client, db_session):
    """Another agent cannot read an analysis owned by a different endpoint."""
    token_a, endpoint_uuid_a = _setup_enrolled_agent(db_session)
    token_b, endpoint_uuid_b = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token_a, endpoint_uuid_a)
    analysis_id = _submit_analysis(client, token_a, event_id).json()["analysis_id"]

    response = client.get(
        f"/api/v1/analysis/{analysis_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert response.status_code == 403, response.text


def test_get_analysis_by_hash(client, db_session):
    """GET /api/v1/analysis/hash/{sha256} returns history for the hash."""
    token, endpoint_uuid = _setup_enrolled_agent(db_session)
    event_id = _create_event(client, token, endpoint_uuid)
    _submit_analysis(client, token, event_id)

    response = client.get(
        f"/api/v1/analysis/hash/{ANALYSIS_TEMPLATE['sha256']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert isinstance(data, list)
    assert len(data) == 1
    assert data[0]["sha256"] == ANALYSIS_TEMPLATE["sha256"]


def test_invalid_analysis_id_rejected(client, db_session):
    """Non-UUID analysis_id returns 400."""
    token, _ = _setup_enrolled_agent(db_session)
    response = client.get(
        "/api/v1/analysis/not-a-uuid",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 400


def test_get_analysis_not_found(client, db_session):
    """Unknown analysis_id returns 404."""
    token, _ = _setup_enrolled_agent(db_session)
    response = client.get(
        "/api/v1/analysis/99999999",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 404


def test_analysis_submission_is_committed_not_just_flushed():
    """
    Regression test: submit_analysis must commit so the row survives outside
    the request-scoped session (guards against the Phase 2 flush-only bug).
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

        # Enroll through the API (enrollment commits itself).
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

        event_id = _create_event(client, token, endpoint_uuid)
        submit_response = _submit_analysis(client, token, event_id)
        assert submit_response.status_code == 201, submit_response.text
        analysis_id = submit_response.json()["analysis_id"]
        submitted_event_id = event_id
    finally:
        app.dependency_overrides.clear()

    # Independent observer session: visible only if the route committed it.
    observer = TestingSessionLocal(bind=test_engine)
    try:
        stmt = select(AnalysisResult).join(FileEvent).where(
            FileEvent.event_id == submitted_event_id,
            AnalysisResult.id == int(analysis_id),
        )
        row = observer.execute(stmt).scalar_one_or_none()
        assert row is not None, "Analysis row was flushed but not committed"
        assert row.overall_risk == "high"
    finally:
        observer.close()


# ---------------------------------------------------------------------------
# Detector (rules + scoring) unit tests
# ---------------------------------------------------------------------------

def test_extension_mismatch_rule():
    indicators, score, classification, explanation = evaluate(
        file_type_category="executable",
        file_type_name="PE32 executable",
        file_name="document.txt",
        file_path="/opt/app/document.txt",
        extension="txt",
        entropy=None,
        file_size=1000,
    )
    rule_ids = [i.rule_id for i in indicators]
    assert rule_ids == ["EXTENSION_MISMATCH"], rule_ids
    assert score == 35
    assert classification == "medium"  # 20-49 is medium


def test_double_extension_rule():
    indicators, score, classification, _ = evaluate(
        file_type_category="executable",
        file_type_name="PE32 executable",
        file_name="report.pdf.exe",
        file_path="/opt/app/report.pdf.exe",
        extension="exe",
        entropy=None,
        file_size=1000,
    )
    rule_ids = [i.rule_id for i in indicators]
    assert rule_ids == ["DOUBLE_EXTENSION"], rule_ids
    assert score == 25


def test_high_entropy_executable_rule():
    indicators, score, _, _ = evaluate(
        file_type_category="executable",
        file_type_name="PE32 executable",
        file_name="packed.exe",
        file_path="/opt/app/packed.exe",
        extension="exe",
        entropy=7.8,
        file_size=1000,
    )
    assert "HIGH_ENTROPY_EXECUTABLE" in [i.rule_id for i in indicators]
    assert score == 20


def test_high_entropy_nonexecutable_not_flagged():
    indicators, score, _, _ = evaluate(
        file_type_category="document",
        file_type_name="PDF document",
        file_name="report.pdf",
        file_path="/opt/app/report.pdf",
        extension="pdf",
        entropy=7.9,
        file_size=1000,
    )
    assert indicators == []
    assert score == 0


def test_suspicious_location_executable():
    indicators, score, _, _ = evaluate(
        file_type_category="executable",
        file_type_name="PE32 executable",
        file_name="tool.exe",
        file_path="/tmp/tool.exe",
        extension="exe",
        entropy=None,
        file_size=1000,
    )
    rule_ids = [i.rule_id for i in indicators]
    assert rule_ids == ["SUSPICIOUS_LOCATION"], rule_ids
    assert score == 15


def test_script_in_unusual_location():
    indicators, score, _, _ = evaluate(
        file_type_category="script",
        file_type_name="Python script",
        file_name="payload.py",
        file_path="/var/tmp/payload.py",
        extension="py",
        entropy=None,
        file_size=1000,
    )
    rule_ids = [i.rule_id for i in indicators]
    assert rule_ids == ["SUSPICIOUS_LOCATION", "SCRIPT_IN_UNUSUAL_LOCATION"], rule_ids
    assert score == 25


def test_clean_text_file_low_risk():
    indicators, score, classification, _ = evaluate(
        file_type_category="text",
        file_type_name="UTF-8 text",
        file_name="readme.txt",
        file_path="/home/user/readme.txt",
        extension="txt",
        entropy=None,
        file_size=1000,
    )
    assert indicators == []
    assert score == 0
    assert classification == "low"


def test_unknown_category_unknown_risk():
    indicators, score, classification, _ = evaluate(
        file_type_category="unknown",
        file_type_name="unknown",
        file_name="blob",
        file_path="/opt/blob",
        extension="",
        entropy=None,
        file_size=1000,
    )
    assert indicators == []
    assert score == 0
    assert classification == "unknown"


def test_score_classification_boundaries():
    assert score_to_classification(0) == "low"
    assert score_to_classification(19) == "low"
    assert score_to_classification(20) == "medium"
    assert score_to_classification(49) == "medium"
    assert score_to_classification(50) == "high"
    assert score_to_classification(79) == "high"
    assert score_to_classification(80) == "critical"
    assert score_to_classification(100) == "critical"
