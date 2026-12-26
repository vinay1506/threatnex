"""THREATNEX — agent integration test.

End-to-end flow without a live backend:
- Generate endpoint identity
- Enroll via mocked API client (201 -> token)
- Create a harmless file in a temp watched dir
- Collect metadata + hash
- Build event
- Deliver via mocked API client (201 -> accepted)
- Re-deliver same event (200 -> duplicate / idempotent)

No real backend, no real filesystem monitoring, no file execution.
"""

import json
import json
import uuid
from pathlib import Path

import pytest

from app.api_client import ApiClient, DeliveryResult
from app.event_builder import EventBuilder
from app.file_hasher import FileHasher
from app.identity import EndpointIdentity, AgentToken
from app.metadata import MetadataCollector


def test_integration_enroll_detect_hash_deliver_idempotent(temp_dir, monkeypatch):
    """Full agent flow: identity -> enroll -> hash -> deliver -> duplicate."""
    # --- 1. Identity ---
    ident_path = temp_dir / "endpoint_id"
    tok_path = temp_dir / "agent_token"
    ident = EndpointIdentity(ident_path)
    endpoint_id = ident.generate()
    ident.save(endpoint_id)
    assert ident.load() == endpoint_id

    # --- 2. Enroll (mocked) ---
    enrollment_payloads = []

    class _FakeEnrollClient:
        def post(self, url, json=None):
            enrollment_payloads.append(json)
            if url == "/api/v1/agents/enroll":
                return _Resp(201, {"agent_token": "enrolled-token-abc123"})
            return _Resp(201, {})

    class _Resp:
        def __init__(self, status_code, json_data):
            self.status_code = status_code
            self._json = json_data
        def json(self):
            return self._json

    api_client = ApiClient(backend_url="http://localhost:8080", agent_token="")
    api_client._client = _FakeEnrollClient()
    success, token, error = api_client.enroll(
        endpoint_id=endpoint_id,
        hostname="integration-test-host",
        os_name="darwin",
        os_version="24.0",
        enrollment_secret="changeme_enrollment_secret",
    )
    assert success is True
    assert token == "enrolled-token-abc123"
    assert error is None
    # Save the token
    agent_tok = AgentToken(tok_path)
    agent_tok.save(token)
    assert agent_tok.load() == token

    # --- 3. Create harmless file ---
    watch_dir = temp_dir / "watch"
    watch_dir.mkdir()
    test_file = watch_dir / "hello.txt"
    test_file.write_text("integration test content", encoding="utf-8")

    # --- 4. Collect metadata ---
    collector = MetadataCollector(endpoint_id=endpoint_id)
    metadata = collector.collect(test_file)
    assert metadata.file_name == "hello.txt"
    assert metadata.extension == ".txt"
    assert metadata.endpoint_id == endpoint_id

    # --- 5. Hash ---
    hasher = FileHasher()
    hash_result = hasher.hash_file(test_file)
    assert hash_result.success is True
    assert hash_result.sha256 is not None
    assert len(hash_result.sha256) == 64

    # --- 6. Build event ---
    builder = EventBuilder(endpoint_id=endpoint_id, agent_id=token)
    event = builder.build(metadata, hash_result)
    assert event.event_type == "file.detected.v1"
    assert event.file_name == "hello.txt"
    assert event.sha256 == hash_result.sha256

    # --- 7. Deliver (mocked) ---
    delivery_results = []

    class _FakeDeliveryClient:
        def __init__(self):
            self.call_count = 0

        def post(self, url, content=None, json_param=None):
            self.call_count += 1
            payload = json.loads(content) if isinstance(content, str) else content
            if self.call_count == 1:
                return _Resp(201, {"status": "accepted"})  # first delivery accepted
            return _Resp(200, {"status": "duplicate"})     # second is duplicate

    api_client2 = ApiClient(backend_url="http://localhost:8080", agent_token=token)
    api_client2._client = _FakeDeliveryClient()

    event_json = event.to_json()
    r1 = api_client2.deliver_event(event_json)
    assert r1.status == DeliveryResult.ACCEPTED

    r2 = api_client2.deliver_event(event_json)
    assert r2.status == DeliveryResult.DUPLICATE

    # --- 8. Verify no shell execution / no file modification ---
    assert test_file.read_text(encoding="utf-8") == "integration test content"


class _Resp:
    """Minimal HTTP response stand-in for mocked clients."""
    def __init__(self, status_code, json_data):
        self.status_code = status_code
        self._json = json_data
    def json(self):
        return self._json


def test_integration_delivery_network_error_graceful(temp_dir):
    """Backend down -> NETWORK_ERROR, no exception raised."""
    import httpx

    class _FakeDeliveryClientForNetwork:
        def post(self, url, content=None, json=None):
            raise httpx.ConnectError("connection refused")

    api_client = ApiClient(
        backend_url="http://localhost:8080",
        agent_token="tok",
        max_retries=1,
        base_delay=0.01,
    )
    api_client._client = _FakeDeliveryClientForNetwork()
    result = api_client.deliver_event('{"event_id":"x"}')
    assert result.status == DeliveryResult.NETWORK_ERROR
