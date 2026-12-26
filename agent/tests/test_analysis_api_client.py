"""THREATNEX Endpoint Agent — analysis submission client tests.

Verifies submit_analysis delivery handling (accept / invalid / auth failure /
server error retries / network error) using mocked HTTPX. No real backend is
required and no file contents are ever transmitted — only structured features.
"""

import json
from unittest.mock import patch

import httpx
import pytest

from app.analysis.models import AnalysisFeatures
from app.api_client import ApiClient, DeliveryResult


class _FakeResponse:
    def __init__(self, status_code: int):
        self.status_code = status_code


class _FakeClient:
    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls = []

    def post(self, url, content=None, json=None):
        self.calls.append((url, content))
        if self.responses:
            return self.responses.pop(0)
        return _FakeResponse(201)

    def close(self):
        pass


def _analysis_json() -> str:
    return json.dumps(
        {
            "event_id": "11111111-1111-1111-1111-111111111111",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "file_type": "PE executable",
            "file_type_category": "executable",
            "file_size": 1024,
            "extension": "exe",
            "file_name": "sample.exe",
            "file_path": "/tmp/threatnex/sample.exe",
        }
    )


def test_submit_analysis_accepted():
    fake = _FakeClient(responses=[_FakeResponse(201)])
    client = ApiClient(backend_url="http://127.0.0.1:8080", agent_token="tok")
    client._client = fake
    result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.ACCEPTED
    assert fake.calls[0][0] == "/api/v1/analysis/submit"


def test_submit_analysis_accepted_200():
    fake = _FakeClient(responses=[_FakeResponse(200)])
    client = ApiClient(backend_url="http://127.0.0.1:8080", agent_token="tok")
    client._client = fake
    result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.ACCEPTED


def test_submit_analysis_invalid_no_retry():
    fake = _FakeClient(responses=[_FakeResponse(400)])
    client = ApiClient(backend_url="http://127.0.0.1:8080", agent_token="tok")
    client._client = fake
    result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.INVALID
    assert len(fake.calls) == 1


def test_submit_analysis_auth_failure_401():
    fake = _FakeClient(responses=[_FakeResponse(401)])
    client = ApiClient(backend_url="http://127.0.0.1:8080", agent_token="tok")
    client._client = fake
    result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.AUTH_FAILURE
    assert len(fake.calls) == 1


def test_submit_analysis_auth_failure_403():
    fake = _FakeClient(responses=[_FakeResponse(403)])
    client = ApiClient(backend_url="http://127.0.0.1:8080", agent_token="tok")
    client._client = fake
    result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.AUTH_FAILURE


def test_submit_analysis_server_error_retries():
    fake = _FakeClient(responses=[_FakeResponse(500), _FakeResponse(500)])
    client = ApiClient(
        backend_url="http://127.0.0.1:8080",
        agent_token="tok",
        max_retries=2,
        base_delay=0.01,
    )
    client._client = fake
    result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.SERVER_ERROR
    assert len(fake.calls) == 2


def test_submit_analysis_network_error_retries():
    client = ApiClient(
        backend_url="http://127.0.0.1:8080",
        agent_token="tok",
        max_retries=2,
        base_delay=0.01,
    )
    client._client = _FakeClient(responses=[])
    with patch.object(client.client, "post", side_effect=httpx.ConnectError("boom")):
        result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.NETWORK_ERROR


def test_submit_analysis_never_raises_on_network_down():
    client = ApiClient(
        backend_url="http://127.0.0.1:8080",
        agent_token="tok",
        max_retries=1,
        base_delay=0.01,
    )
    client._client = _FakeClient(responses=[])
    with patch.object(
        client.client, "post", side_effect=httpx.ConnectError("boom")
    ):
        result = client.submit_analysis(_analysis_json())
    assert result.status == DeliveryResult.NETWORK_ERROR


def test_submit_analysis_uses_bearer_token_header():
    """The Authorization header must be configured on the httpx client."""
    client = ApiClient(backend_url="http://127.0.0.1:8080", agent_token="secret-token")
    headers = client.client.headers
    assert headers.get("Authorization") == "Bearer secret-token"
    assert headers.get("Content-Type") == "application/json"


def test_submit_analysis_analysisfeatures_roundtrip():
    """AnalysisFeatures model_dump can be serialized for submission."""
    features = AnalysisFeatures(
        event_id="11111111-1111-1111-1111-111111111111",
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_type="PE executable",
        file_type_category="executable",
        file_size=1024,
        extension="exe",
        file_name="sample.exe",
        file_path="/tmp/threatnex/sample.exe",
        score=35,
        classification="high",
    )
    payload = json.loads(features.model_dump_json())
    assert payload["event_id"] == "11111111-1111-1111-1111-111111111111"
    assert payload["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    # Advisory score/classification travel with the features; backend recomputes
    # authoritatively, so the agent never sends a verdict as the source of truth.
    assert payload["score"] == 35
    assert payload["classification"] == "high"
