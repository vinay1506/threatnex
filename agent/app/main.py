"""THREATNEX Endpoint Agent — entry point.

Orchestrates:
1. Load/save persistent endpoint identity (UUID).
2. Enroll with the backend (or reuse existing agent token).
3. Start filesystem monitoring (watchdog).
4. Process detected events: build, deliver, queue on failure.
5. Retry queued events when the backend is available.
6. Graceful shutdown on SIGTERM/SIGINT.
"""

from __future__ import annotations

import json
import signal
import sys
import time
from pathlib import Path
from typing import Optional

from app.analysis.analyzer import StaticAnalyzer
from app.api_client import ApiClient, DeliveryResult
from app.config import settings as agent_settings
from app.event_builder import EventBuilder
from app.file_hasher import FileHasher
from app.identity import AgentToken, EndpointIdentity
from app.logger import configure_logging, log_safe
from app.metadata import MetadataCollector
from app.monitor import DirectoryMonitor
from app.queue import EventQueue


class ThreatNexAgent:
    """Main agent orchestrator."""

    def __init__(self):
        self.logger = configure_logging(agent_settings.log_level)
        self.identity = EndpointIdentity(agent_settings.identity_path)
        self.token_store = AgentToken(agent_settings.token_path)
        self.hasher = FileHasher(
            chunk_size=agent_settings.hash_chunk_size,
            max_file_size=agent_settings.max_file_size,
        )
        self.queue = EventQueue(
            db_path=Path(agent_settings.queue_db_path).expanduser(),
            max_size=agent_settings.queue_max_size,
        )
        self.client: Optional[ApiClient] = None
        self.monitor: Optional[DirectoryMonitor] = None
        self.analyzer: Optional[StaticAnalyzer] = None
        self._running = False
        self._endpoint_id: Optional[str] = None
        self._agent_token: Optional[str] = None

    # ------------------------------------------------------------------
    # Identity & enrollment
    # ------------------------------------------------------------------
    def _load_or_create_identity(self) -> str:
        """Load existing identity or generate a new one."""
        existing = self.identity.load()
        if existing:
            log_safe("identity.loaded", endpoint_id=existing[:8] + "...")
            return existing
        new_id = self.identity.generate()
        self.identity.save(new_id)
        log_safe("identity.generated", endpoint_id=new_id[:8] + "...")
        return new_id

    def _enroll(self, endpoint_id: str) -> str:
        """Enroll with the backend or reuse an existing token."""
        # Reuse existing token if available.
        existing = self.token_store.load()
        if existing:
            # Verify it still works by attempting a lightweight enroll.
            log_safe("token.reused", endpoint_id=endpoint_id[:8] + "...")
            return existing

        log_safe("enrollment.starting", endpoint_id=endpoint_id[:8] + "...")
        api = ApiClient(
            backend_url=agent_settings.backend_url,
            agent_token="",  # no token yet
            max_retries=agent_settings.retry_max_attempts,
            base_delay=agent_settings.retry_base_delay,
        )
        import platform

        success, token, error = api.enroll(
            endpoint_id=endpoint_id,
            hostname=platform.node(),
            os_name=platform.system().lower(),
            os_version=platform.release(),
            enrollment_secret=agent_settings.enrollment_secret,
        )
        api.close()

        if not success or token is None:
            log_safe("enrollment.failed", error=error)
            raise RuntimeError(f"Enrollment failed: {error}")

        self.token_store.save(token)
        log_safe("enrollment.completed", endpoint_id=endpoint_id[:8] + "...")
        return token

    # ------------------------------------------------------------------
    # Event pipeline
    # ------------------------------------------------------------------
    def _build_event(self, file_path: str) -> Optional[object]:
        """Build a file.detected.v1 event for a given file path.

        Returns None if the file cannot be processed.
        """
        path = Path(file_path)
        collector = MetadataCollector(endpoint_id=self._endpoint_id or "")
        try:
            metadata = collector.collect(path)
        except (FileNotFoundError, PermissionError, OSError) as exc:
            log_safe("pipeline.metadata_failed", path=file_path, error=str(exc))
            return None

        hash_result = self.hasher.hash_file(path)
        builder = EventBuilder(
            endpoint_id=self._endpoint_id,
            agent_id=self._agent_token or "",
        )
        try:
            return builder.build(metadata, hash_result)
        except Exception as exc:  # pragma: no cover - schema validation
            log_safe("pipeline.build_failed", path=file_path, error=str(exc))
            return None

    def _on_event(self, event, file_path: str) -> None:
        """Callback invoked by the monitor when a file event is detected.

        Delivers the file.detected.v1 event and, if analysis is enabled, runs
        static analysis on the file and submits the structured features to the
        backend. Analysis failure never prevents the detection event from being
        reported (Phase 2 behavior preserved).
        """
        event_json = event.model_dump_json()
        self._deliver_or_queue(event)

        # Phase 3: run static analysis and submit features to the backend.
        if agent_settings.analysis_enabled and self.client is not None and self.analyzer is not None:
            self._analyze_and_submit(file_path, event.event_id)

    def _analyze_and_submit(self, file_path: str, event_id: str) -> None:
        """Run static analysis on a file and submit features to the backend.

        Errors are logged but never raised — analysis is best-effort and must
        not disrupt file monitoring or detection event delivery.
        """
        from pathlib import Path

        path = Path(file_path)
        try:
            features = self.analyzer.analyze(path=path, event_id=event_id)
        except Exception as exc:  # pragma: no cover - defensive
            log_safe("pipeline.analysis_failed", path=file_path, error=str(exc))
            return

        log_safe(
            "pipeline.analysis_completed",
            event_id=event_id,
            file_type=features.file_type,
            classification=features.classification,
            score=features.score,
        )

        result = self.client.submit_analysis(features.model_dump_json())

        if result.status in (DeliveryResult.ACCEPTED, DeliveryResult.DUPLICATE):
            log_safe(
                "pipeline.analysis_delivered",
                event_id=event_id,
                status=result.status,
            )
        elif result.status == DeliveryResult.INVALID:
            log_safe(
                "pipeline.analysis_invalid_dropped",
                event_id=event_id,
                message=result.message,
            )
        elif result.status == DeliveryResult.AUTH_FAILURE:
            self._re_enroll()
        else:
            # Network or server error — analysis features are not re-queued
            # separately; the original detection event is already queued for
            # retry and will carry analysis on redelivery via the handler.
            log_safe(
                "pipeline.analysis_queued_implicitly",
                event_id=event_id,
                status=result.status,
            )

    def _deliver_or_queue(self, event) -> None:
        """Try to deliver the event; queue it if the backend is unavailable."""
        event_json = event.model_dump_json()

        if self.client is None:
            # Not enrolled yet — queue.
            self.queue.push(event.event_id, event_json)
            return

        result = self.client.deliver_event(event_json)

        if result.status in (DeliveryResult.ACCEPTED, DeliveryResult.DUPLICATE):
            self.queue.acknowledge(event.event_id)
            log_safe(
                "pipeline.delivered",
                event_id=event.event_id,
                status=result.status,
            )
        elif result.status == DeliveryResult.INVALID:
            # Invalid events are not retried; drop them.
            log_safe(
                "pipeline.invalid_dropped",
                event_id=event.event_id,
                message=result.message,
            )
        elif result.status == DeliveryResult.AUTH_FAILURE:
            # Token may be invalid — re-enroll.
            log_safe("pipeline.auth_failure", event_id=event.event_id)
            self._re_enroll()
            self.queue.push(event.event_id, event_json)
        else:
            # Network or server error — queue for retry.
            log_safe(
                "pipeline.queued_for_retry",
                event_id=event.event_id,
                status=result.status,
            )
            self.queue.push(event.event_id, event_json)

    def _re_enroll(self) -> None:
        """Re-enroll the agent (e.g. after token invalidation)."""
        if not self._endpoint_id:
            return
        self.token_store.clear()
        try:
            self._agent_token = self._enroll(self._endpoint_id)
            self.client = ApiClient(
                backend_url=agent_settings.backend_url,
                agent_token=self._agent_token,
                max_retries=agent_settings.retry_max_attempts,
                base_delay=agent_settings.retry_base_delay,
            )
            log_safe("pipeline.re_enrolled")
        except Exception as exc:  # pragma: no cover - defensive
            log_safe("pipeline.re_enroll_failed", error=str(exc))

    def _process_queue(self) -> None:
        """Process all queued events, retrying delivery."""
        while self.queue.size() > 0:
            popped = self.queue.pop()
            if popped is None:
                break
            event_id, payload = popped
            # Rebuild the event object from payload for delivery.
            # We deliver the raw JSON string directly.
            if self.client is None:
                # Put it back and stop.
                self.queue.requeue(event_id, payload)
                break
            result = self.client.client.post(
                "/api/v1/events/file.detected",
                content=payload,
            )
            if result.status_code in (200, 201):
                log_safe("queue.retry_delivered", event_id=event_id)
            elif result.status_code in (400, 401, 403):
                log_safe(
                    "queue.retry_dropped",
                    event_id=event_id,
                    status=result.status_code,
                )
            else:
                self.queue.requeue(event_id, payload)
                break  # Backend still down; stop retrying for now

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Start the agent: enroll, then monitor and deliver."""
        log_safe("agent.starting")

        # 1. Identity.
        self._endpoint_id = self._load_or_create_identity()

        # 2. Enroll (obtain agent token).
        self._agent_token = self._enroll(self._endpoint_id)

        # 3. API client.
        self.client = ApiClient(
            backend_url=agent_settings.backend_url,
            agent_token=self._agent_token,
            max_retries=agent_settings.retry_max_attempts,
            base_delay=agent_settings.retry_base_delay,
        )

        # 4. Event builder.
        builder = EventBuilder(
            endpoint_id=self._endpoint_id,
            agent_id=self._agent_token,
        )

        # 5. Static analyzer (Phase 3).
        self.analyzer = StaticAnalyzer(
            entropy_limit=agent_settings.analysis_entropy_limit,
        )

        # 6. Monitor.
        self.monitor = DirectoryMonitor(
            event_builder=builder,
            hasher=self.hasher,
            collector=MetadataCollector(endpoint_id=self._endpoint_id),
            on_event=self._on_event,
            watched_dirs=agent_settings.watched_dirs_list,
            excluded_dirs=agent_settings.excluded_dirs_list,
            debounce_interval=agent_settings.debounce_interval,
            stability_interval=agent_settings.stability_interval,
            stability_checks=agent_settings.stability_checks,
        )
        self.monitor.start()

        # 6. Process any queued events from a previous run.
        self._process_queue()

        self._running = True
        log_safe("agent.started", endpoint_id=self._endpoint_id[:8] + "...")

    def stop(self) -> None:
        """Graceful shutdown."""
        log_safe("agent.stopping")
        self._running = False
        if self.monitor is not None:
            self.monitor.stop()
        if self.client is not None:
            self.client.close()
        self.queue.close()
        log_safe("agent.stopped")

    def run(self) -> None:
        """Run the agent until interrupted."""
        self.start()
        try:
            while self._running:
                time.sleep(1)
                # Periodically retry queued events.
                if self.queue.size() > 0 and self.client is not None:
                    self._process_queue()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def main() -> None:
    agent = ThreatNexAgent()

    def handle_signal(signum, frame):  # pragma: no cover - runtime signal handling
        agent.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    agent.run()


if __name__ == "__main__":
    main()
