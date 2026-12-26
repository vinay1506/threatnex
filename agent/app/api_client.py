"""THREATNEX Endpoint Agent — HTTP API client with retries.

Uses HTTPX for backend communication:
- Configurable backend URL, connection timeout, request timeout.
- Bounded retry attempts with exponential backoff.
- Bearer token authentication.
- Graceful handling of backend downtime (returns False, never raises).
- Distinguishes accepted, duplicate, invalid, auth failure, server error.
"""

from __future__ import annotations

import httpx

from app.logger import log_safe


class DeliveryResult:
    """Outcome of a delivery attempt."""

    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    INVALID = "invalid"
    AUTH_FAILURE = "auth_failure"
    SERVER_ERROR = "server_error"
    NETWORK_ERROR = "network_error"

    def __init__(
        self,
        status: str,
        message: str = "",
        retry_after: float | None = None,
    ):
        self.status = status
        self.message = message
        self.retry_after = retry_after


class ApiClient:
    """HTTP client for delivering events to the THREATNEX backend."""

    def __init__(
        self,
        backend_url: str,
        agent_token: str,
        timeout: float = 10.0,
        max_retries: int = 5,
        base_delay: float = 2.0,
    ):
        self.backend_url = backend_url.rstrip("/")
        self.agent_token = agent_token
        self.timeout = timeout
        self.max_retries = max_retries
        self.base_delay = base_delay
        self._client: Optional[httpx.Client] = None

    @property
    def client(self) -> httpx.Client:
        """Lazily create the HTTPX client."""
        if self._client is None:
            self._client = httpx.Client(
                base_url=self.backend_url,
                timeout=httpx.Timeout(self.timeout),
                headers={
                    "Authorization": f"Bearer {self.agent_token}",
                    "Content-Type": "application/json",
                    "User-Agent": "threatnex-agent/1.0.0",
                },
            )
        return self._client

    def deliver_event(self, event_json: str) -> DeliveryResult:
        """Deliver a single event JSON string to the backend.

        Retries on network errors and 5xx responses. Returns immediately
        (no retry) on 401/403/400. Never raises.
        """
        url = "/api/v1/events/file.detected"
        last_result: DeliveryResult | None = None

        for attempt in range(1, self.max_retries + 1):
            try:
                response = self.client.post(url, content=event_json)
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                log_safe(
                    "delivery.network_error",
                    attempt=attempt,
                    max_retries=self.max_retries,
                    error=type(exc).__name__,
                )
                last_result = DeliveryResult(
                    status=DeliveryResult.NETWORK_ERROR,
                    message=str(exc),
                )
                if attempt < self.max_retries:
                    self._backoff(attempt)
                    continue
                return last_result
            except httpx.HTTPError as exc:
                log_safe("delivery.http_error", error=str(exc))
                return DeliveryResult(
                    status=DeliveryResult.NETWORK_ERROR,
                    message=str(exc),
                )

            # Handle response status.
            if response.status_code == 201:
                log_safe("delivery.accepted")
                return DeliveryResult(status=DeliveryResult.ACCEPTED)
            if response.status_code == 200:
                log_safe("delivery.duplicate")
                return DeliveryResult(status=DeliveryResult.DUPLICATE)
            if response.status_code == 400:
                log_safe("delivery.invalid_event")
                return DeliveryResult(status=DeliveryResult.INVALID)
            if response.status_code in (401, 403):
                log_safe("delivery.auth_failure", status=response.status_code)
                return DeliveryResult(status=DeliveryResult.AUTH_FAILURE)
            if 500 <= response.status_code < 600:
                log_safe(
                    "delivery.server_error",
                    status=response.status_code,
                    attempt=attempt,
                )
                last_result = DeliveryResult(
                    status=DeliveryResult.SERVER_ERROR,
                    message=f"HTTP {response.status_code}",
                )
                if attempt < self.max_retries:
                    self._backoff(attempt)
                    continue
                return last_result
            # Unexpected status — treat as server error.
            last_result = DeliveryResult(
                status=DeliveryResult.SERVER_ERROR,
                message=f"HTTP {response.status_code}",
            )
            if attempt < self.max_retries:
                self._backoff(attempt)
                continue
            return last_result

        return last_result or DeliveryResult(status=DeliveryResult.NETWORK_ERROR)

    def enroll(
        self,
        endpoint_id: str,
        hostname: str,
        os_name: str,
        os_version: str | None,
        enrollment_secret: str,
    ) -> tuple[bool, str | None, str | None]:
        """Enroll the agent with the backend.

        Returns (success, agent_token, error_message).
        """
        url = "/api/v1/agents/enroll"
        payload = {
            "endpoint_id": endpoint_id,
            "hostname": hostname,
            "os": os_name,
            "os_version": os_version,
            "enrollment_secret": enrollment_secret,
        }

        for attempt in range(1, self.max_retries + 1):
            try:
                response = self.client.post(url, json=payload)
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                if attempt < self.max_retries:
                    self._backoff(attempt)
                    continue
                return False, None, f"network error: {exc}"
            except httpx.HTTPError as exc:
                return False, None, f"http error: {exc}"

            if response.status_code == 201:
                data = response.json()
                token = data.get("agent_token")
                log_safe("enrollment.success")
                return True, token, None
            if response.status_code in (401, 403):
                return False, None, "enrollment rejected: invalid secret"
            if 500 <= response.status_code < 600:
                if attempt < self.max_retries:
                    self._backoff(attempt)
                    continue
                return False, None, f"server error: HTTP {response.status_code}"
            return False, None, f"unexpected: HTTP {response.status_code}"

        return False, None, "max retries exceeded"

    def _backoff(self, attempt: int) -> None:
        """Exponential backoff before the next retry."""
        import time

        delay = self.base_delay * (2 ** (attempt - 1))
        log_safe("delivery.retry_backoff", attempt=attempt, delay=delay)
        time.sleep(delay)

    def close(self) -> None:
        """Close the HTTPX client."""
        if self._client is not None:
            self._client.close()
            self._client = None

    # ------------------------------------------------------------------
    # Analysis submission (Phase 3)
    # ------------------------------------------------------------------

    def submit_analysis(self, analysis_json: str) -> DeliveryResult:
        """Submit structured analysis features to the backend.

        POSTs to /api/v1/analysis/submit with the agent's Bearer token.
        Retries on network errors and 5xx; returns immediately on 4xx.
        Never raises.

        The backend performs authoritative rule evaluation; the agent sends
        only structured features, never file contents.
        """
        url = "/api/v1/analysis/submit"
        last_result: DeliveryResult | None = None

        for attempt in range(1, self.max_retries + 1):
            try:
                response = self.client.post(url, content=analysis_json)
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                log_safe(
                    "delivery.network_error",
                    endpoint="analysis.submit",
                    attempt=attempt,
                    max_retries=self.max_retries,
                    error=type(exc).__name__,
                )
                last_result = DeliveryResult(
                    status=DeliveryResult.NETWORK_ERROR,
                    message=str(exc),
                )
                if attempt < self.max_retries:
                    self._backoff(attempt)
                    continue
                return last_result
            except httpx.HTTPError as exc:
                log_safe("delivery.http_error", endpoint="analysis.submit", error=str(exc))
                return DeliveryResult(
                    status=DeliveryResult.NETWORK_ERROR,
                    message=str(exc),
                )

            if response.status_code in (200, 201):
                log_safe("delivery.analysis_accepted")
                return DeliveryResult(status=DeliveryResult.ACCEPTED)
            if response.status_code == 400:
                log_safe("delivery.invalid_analysis")
                return DeliveryResult(status=DeliveryResult.INVALID)
            if response.status_code in (401, 403):
                log_safe("delivery.auth_failure", status=response.status_code, endpoint="analysis.submit")
                return DeliveryResult(status=DeliveryResult.AUTH_FAILURE)
            if 500 <= response.status_code < 600:
                log_safe(
                    "delivery.server_error",
                    status=response.status_code,
                    attempt=attempt,
                    endpoint="analysis.submit",
                )
                last_result = DeliveryResult(
                    status=DeliveryResult.SERVER_ERROR,
                    message=f"HTTP {response.status_code}",
                )
                if attempt < self.max_retries:
                    self._backoff(attempt)
                    continue
                return last_result
            last_result = DeliveryResult(
                status=DeliveryResult.SERVER_ERROR,
                message=f"HTTP {response.status_code}",
            )
            if attempt < self.max_retries:
                self._backoff(attempt)
                continue
            return last_result

        return last_result or DeliveryResult(status=DeliveryResult.NETWORK_ERROR)

    # Allow type checkers to see Optional import used.
    _optional_placeholder: Optional[str] = None
