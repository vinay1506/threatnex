"""THREATNEX — agent API client tests.

Verifies ApiClient delivery result handling and retry behavior using mocked
HTTPX responses. No real backend is required.
"""

from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest

from app.api_client import ApiClient, DeliveryResult


class _FakeResponse:
    """Minimal httpx.Response stand-in."""

    def __init__(self, status_code: int):
        self.status_code = status_code

    def json(self):
        return {"agent_token": "tok-abc123"}


class _FakeClient:
    """Captures posts and returns canned responses."""

    def __init__(self, responses=None):
        self.responses = responses or []
        self.calls = []

    def post(self, url, content=None, json=None):
        self.calls.append((url, content, json))
        if self.responses:
            return self.responses.pop(0)
        return _FakeResponse(201)

    def close(self):
        pass


def test_delivery_accepted():
    """201 -> ACCEPTED."""
    fake = _FakeClient(responses=[_FakeResponse(201)])
    client = ApiClient(backend_url="http://localhost:8080", agent_token="tok")
    client._client = fake
    result = client.deliver_event('{"event_id":"x"}')
    assert result.status == DeliveryResult.ACCEPTED


def test_delivery_duplicate():
    """200 -> DUPLICATE."""
    fake = _FakeClient(responses=[_FakeResponse(200)])
    client = ApiClient(backend_url="http://localhost:8080", agent_token="tok")
    client._client = fake
    result = client.deliver_event('{"event_id":"x"}')
    assert result.status == DeliveryResult.DUPLICATE


def test_delivery_invalid():
    """400 -> INVALID (no retry)."""
    fake = _FakeClient(responses=[_FakeResponse(400)])
    client = ApiClient(backend_url="http://localhost:8080", agent_token="tok")
    client._client = fake
    result = client.deliver_event('{"event_id":"x"}')
    assert result.status == DeliveryResult.INVALID
    assert len(fake.calls) == 1  # no retry


def test_delivery_auth_failure_401():
    """401 -> AUTH_FAILURE (no retry)."""
    fake = _FakeClient(responses=[_FakeResponse(401)])
    client = ApiClient(backend_url="http://localhost:8080", agent_token="tok")
    client._client = fake
    result = client.deliver_event('{"event_id":"x"}')
    assert result.status == DeliveryResult.AUTH_FAILURE


def test_delivery_auth_failure_403():
    """403 -> AUTH_FAILURE (no retry)."""
    fake = _FakeClient(responses=[_FakeResponse(403)])
    client = ApiClient(backend_url="http://localhost:8080", agent_token="tok")
    client._client = fake
    result = client.deliver_event('{"event_id":"x"}')
    assert result.status == DeliveryResult.AUTH_FAILURE


def test_delivery_server_error_retries():
    """5xx -> SERVER_ERROR with retries, then returns SERVER_ERROR."""
    fake = _FakeClient(responses=[_FakeResponse(500), _FakeResponse(500)])
    client = ApiClient(
        backend_url="http://localhost:8080",
        agent_token="tok",
        max_retries=2,
        base_delay=0.01,
    )
    client._client = fake
    result = client.deliver_event('{"event_id":"x"}')
    assert result.status == DeliveryResult.SERVER_ERROR
    assert len(fake.calls) == 2  # retried once


def test_delivery_network_error_retries():
    """ConnectError -> NETWORK_ERROR with retries."""
    client = ApiClient(
        backend_url="http://localhost:8080",
        agent_token="tok",
        max_retries=2,
        base_delay=0.01,
    )
    client._client = _FakeClient(responses=[])

    with patch.object(client.client, "post", side_effect=httpx.ConnectError("boom")):
        result = client.deliver_event('{"event_id":"x"}')

    assert result.status == DeliveryResult.NETWORK_ERROR


def test_enrollment_success():
    """201 -> (True, token, None)."""
    fake = _FakeClient(responses=[_FakeResponse(201)])
    client = ApiClient(backend_url="http://localhost:8080", agent_token="tok")
    client._client = fake
    success, token, error = client.enroll(
        endpoint_id="ep-1",
        hostname="host",
        os_name="macos",
        os_version="14.0",
        enrollment_secret="secret",
    )
    assert success is True
    assert token == "tok-abc123"
    assert error is None


def test_enrollment_rejected():
    """401 -> (False, None, error)."""
    fake = _FakeClient(responses=[_FakeResponse(401)])
    client = ApiClient(backend_url="http://localhost:8080", agent_token="tok")
    client._client = fake
    success, token, error = client.enroll(
        endpoint_id="ep-1",
        hostname="host",
        os_name="macos",
        os_version="14.0",
        enrollment_secret="wrong",
    )
    assert success is False
    assert token is None
    assert "invalid secret" in error


def test_enrollment_network_error():
    """ConnectError -> (False, None, error)."""
    client = ApiClient(
        backend_url="http://localhost:8080",
        agent_token="tok",
        max_retries=1,
        base_delay=0.01,
    )
    client._client = _FakeClient(responses=[])
    with patch.object(client.client, "post", side_effect=httpx.ConnectError("boom")):
        success, token, error = client.enroll(
            endpoint_id="ep-1",
            hostname="host",
            os_name="macos",
            os_version="14.0",
            enrollment_secret="secret",
        )
    assert success is False
    assert token is None
    assert "network error" in error
