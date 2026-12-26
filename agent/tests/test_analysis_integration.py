"""THREATNEX Endpoint Agent — analysis integration tests.

End-to-end analysis flow without a live backend:
- Analyze a harmless file with StaticAnalyzer
- Submit structured features via mocked ApiClient
- Verify the submission payload is well-formed and accepted
- Verify analysis failure never blocks the flow (best-effort)

No real backend, no file execution, no file contents transmitted.
"""

import json
from pathlib import Path

import pytest

from app.analysis.analyzer import StaticAnalyzer
from app.api_client import ApiClient, DeliveryResult


class _Resp:
    def __init__(self, status_code, json_data):
        self.status_code = status_code
        self._json = json_data

    def json(self):
        return self._json


class _FakeSubmitClient:
    """Captures analysis submissions and returns canned responses."""

    def __init__(self, status_code=201, json_data=None):
        self.status_code = status_code
        self.json_data = json_data or {}
        self.submissions = []

    def post(self, url, content=None, json=None):
        self.submissions.append((url, content))
        return _Resp(self.status_code, self.json_data)


def _make_pe_like_file(tmp_path) -> Path:
    """Harmless file with PE magic bytes and a misleading .txt extension."""
    p = tmp_path / "document.txt"
    p.write_bytes(b"\x4d\x5a\x90\x00\x03" + b"\x00" * 200)
    return p


def test_analysis_flow_analyze_and_submit_accepted(tmp_path):
    """Full flow: analyze file -> submit features -> accepted."""
    file_path = _make_pe_like_file(tmp_path)

    # --- Analyze ---
    analyzer = StaticAnalyzer()
    features = analyzer.analyze(
        path=file_path,
        event_id="11111111-1111-1111-1111-111111111111",
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_size=file_path.stat().st_size,
    )
    assert features.file_type_category == "executable"
    assert any(ind.rule_id == "EXTENSION_MISMATCH" for ind in features.indicators)

    # --- Submit (mocked backend) ---
    submit_client = _FakeSubmitClient(status_code=201)
    api_client = ApiClient(backend_url="http://localhost:8080", agent_token="tok-abc")
    api_client._client = submit_client

    payload = json.loads(features.model_dump_json())
    result = api_client.submit_analysis(json.dumps(payload))
    assert result.status == DeliveryResult.ACCEPTED

    # Verify the submission URL and that no file contents are in the payload.
    assert submit_client.submissions[0][0] == "/api/v1/analysis/submit"
    submitted = json.loads(submit_client.submissions[0][1])
    assert "file_path" in submitted  # path metadata only, never contents
    assert "file_content" not in submitted
    assert "data" not in submitted  # no raw file bytes
    assert submitted["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_analysis_submission_invalid_is_not_retried(tmp_path):
    """400 -> INVALID, no retry (best-effort, never blocks)."""
    file_path = _make_pe_like_file(tmp_path)
    analyzer = StaticAnalyzer()
    features = analyzer.analyze(
        path=file_path,
        event_id="11111111-1111-1111-1111-111111111111",
    )

    submit_client = _FakeSubmitClient(status_code=400)
    api_client = ApiClient(backend_url="http://localhost:8080", agent_token="tok-abc")
    api_client._client = submit_client

    payload = json.loads(features.model_dump_json())
    result = api_client.submit_analysis(json.dumps(payload))
    assert result.status == DeliveryResult.INVALID
    assert len(submit_client.submissions) == 1  # no retry


def test_analysis_submission_network_error_is_swallowed(tmp_path):
    """Backend down -> NETWORK_ERROR, never raised, never blocks detection."""
    file_path = _make_pe_like_file(tmp_path)
    analyzer = StaticAnalyzer()
    features = analyzer.analyze(
        path=file_path,
        event_id="11111111-1111-1111-1111-111111111111",
    )

    class _DownClient:
        def post(self, url, content=None, json=None):
            import httpx

            raise httpx.ConnectError("connection refused")

    api_client = ApiClient(
        backend_url="http://localhost:8080", agent_token="tok-abc", max_retries=1,
        base_delay=0.01,
    )
    api_client._client = _DownClient()

    payload = json.loads(features.model_dump_json())
    result = api_client.submit_analysis(json.dumps(payload))
    assert result.status == DeliveryResult.NETWORK_ERROR
