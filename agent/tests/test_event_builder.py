"""THREATNEX — agent event builder tests.

Verifies FileDetectedEvent validation and EventBuilder.build() produce
strictly valid file.detected.v1 events.
"""

from pathlib import Path

import pytest

from app.event_builder import EventBuilder, FileDetectedEvent
from app.file_hasher import HashResult
from app.metadata import FileMetadata


def _sample_metadata() -> FileMetadata:
    return FileMetadata(
        file_path="/tmp/threatnex/sample.txt",
        file_name="sample.txt",
        extension=".txt",
        file_size=100,
        file_type="text/plain",
        created_at="2026-12-26T12:00:00+00:00",
        modified_at="2026-12-26T12:00:00+00:00",
        endpoint_id="ep-123",
        os_name="darwin",
        os_version="24.0",
    )


def _sample_hash_result(success: bool = True) -> HashResult:
    return HashResult(
        success=success,
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        if success
        else None,
        file_size=100 if success else None,
        error=None if success else "file_not_found",
    )


def test_build_successful_event():
    """build() produces a valid file.detected.v1 event."""
    builder = EventBuilder(endpoint_id="ep-123", agent_id="agent-token-xyz")
    event = builder.build(_sample_metadata(), _sample_hash_result(True))

    assert event.event_type == "file.detected.v1"
    assert event.version == "1.0"
    assert event.source == "endpoint_agent"
    assert event.endpoint_id == "ep-123"
    assert event.agent_id == "agent-token-xyz"
    assert event.file_name == "sample.txt"
    assert event.file_type == "text/plain"
    assert event.sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    # event_id is a valid UUID
    import uuid
    uuid.UUID(event.event_id)
    # timestamp is ISO-8601
    assert event.timestamp.endswith("+00:00") or event.timestamp.endswith("Z")


def test_build_failed_hash_event():
    """build() still produces an event when hashing failed (sha256=None)."""
    builder = EventBuilder(endpoint_id="ep-123", agent_id="agent-token-xyz")
    event = builder.build(_sample_metadata(), _sample_hash_result(False))

    assert event.sha256 is None
    assert event.event_type == "file.detected.v1"


def test_build_failure_event():
    """build_failure_event() produces an event with the given error."""
    builder = EventBuilder(endpoint_id="ep-123", agent_id="agent-token-xyz")
    event = builder.build_failure_event(_sample_metadata(), "permission_denied")

    assert event.sha256 is None
    assert event.event_type == "file.detected.v1"


def test_event_validation_rejects_bad_event_type():
    """FileDetectedEvent rejects invalid event_type."""
    with pytest.raises(Exception):
        FileDetectedEvent(
            event_id="11111111-1111-1111-1111-111111111111",
            event_type="file.analyzed.v1",  # wrong
            version="1.0",
            timestamp="2026-12-26T12:00:00+00:00",
            source="endpoint_agent",
            endpoint_id="ep-123",
            agent_id="agent-xyz",
            file_path="/tmp/test.txt",
            file_name="test.txt",
        )


def test_event_validation_rejects_bad_uuid():
    """FileDetectedEvent rejects non-UUID event_id."""
    with pytest.raises(Exception):
        FileDetectedEvent(
            event_id="not-a-uuid",
            event_type="file.detected.v1",
            version="1.0",
            timestamp="2026-12-26T12:00:00+00:00",
            source="endpoint_agent",
            endpoint_id="ep-123",
            agent_id="agent-xyz",
            file_path="/tmp/test.txt",
            file_name="test.txt",
        )


def test_event_validation_rejects_path_traversal():
    """FileDetectedEvent rejects path traversal in file_path."""
    with pytest.raises(Exception):
        FileDetectedEvent(
            event_id="11111111-1111-1111-1111-111111111111",
            event_type="file.detected.v1",
            version="1.0",
            timestamp="2026-12-26T12:00:00+00:00",
            source="endpoint_agent",
            endpoint_id="ep-123",
            agent_id="agent-xyz",
            file_path="/etc/../secret.txt",
            file_name="secret.txt",
        )


def test_event_validation_rejects_bad_sha256():
    """FileDetectedEvent rejects non-64-hex sha256."""
    with pytest.raises(Exception):
        FileDetectedEvent(
            event_id="11111111-1111-1111-1111-111111111111",
            event_type="file.detected.v1",
            version="1.0",
            timestamp="2026-12-26T12:00:00+00:00",
            source="endpoint_agent",
            endpoint_id="ep-123",
            agent_id="agent-xyz",
            file_path="/tmp/test.txt",
            file_name="test.txt",
            sha256="not-hex",
        )


def test_event_to_json():
    """to_json() produces valid JSON."""
    builder = EventBuilder(endpoint_id="ep-123", agent_id="agent-token-xyz")
    event = builder.build(_sample_metadata(), _sample_hash_result(True))
    json_str = event.to_json()
    assert "file.detected.v1" in json_str
    assert "sample.txt" in json_str
