"""THREATNEX — agent test configuration and shared fixtures."""

import os
import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def temp_dir():
    """Provide a temporary directory that is cleaned up after the test."""
    with tempfile.TemporaryDirectory() as td:
        yield Path(td)


@pytest.fixture
def identity_path(temp_dir):
    """Path to a temporary endpoint identity file."""
    return temp_dir / "endpoint_id"


@pytest.fixture
def token_path(temp_dir):
    """Path to a temporary agent token file."""
    return temp_dir / "agent_token"


@pytest.fixture
def queue_path(temp_dir):
    """Path to a temporary queue database."""
    return temp_dir / "event_queue.db"


@pytest.fixture
def endpoint_id():
    """A stable UUID-based endpoint identity for tests."""
    import uuid
    return str(uuid.uuid4())


@pytest.fixture
def agent_token():
    """A stable agent token for tests."""
    return "agent-token-test-1234567890abcdef"


@pytest.fixture
def sample_event_json():
    """A sample file.detected.v1 event JSON string."""
    import json
    return json.dumps({
        "event_id": "11111111-1111-1111-1111-111111111111",
        "event_type": "file.detected.v1",
        "version": "1.0",
        "timestamp": "2026-12-26T12:34:56+00:00",
        "source": "endpoint_agent",
        "endpoint_id": "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
        "agent_id": "agent-token-test-1234567890abcdef",
        "file_path": "/tmp/threatnex/test_file.txt",
        "file_name": "test_file.txt",
        "file_size": 1234,
        "file_type": "text/plain",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "created_at": "2026-12-26T12:34:50+00:00",
        "modified_at": "2026-12-26T12:34:50+00:00",
    })
