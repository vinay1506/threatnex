"""THREATNEX — agent directory monitor tests.

Verifies DirectoryMonitor construction, start/stop lifecycle, and that missing
watch directories are skipped gracefully. No long-running observer is started.
"""

from pathlib import Path

import pytest

from app.event_builder import EventBuilder
from app.event_handler import FileEventHandler
from app.file_hasher import FileHasher
from app.monitor import DirectoryMonitor
from app.metadata import MetadataCollector


def test_monitor_initial_state(temp_dir):
    """Monitor starts in not-running state."""
    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    monitor = DirectoryMonitor(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: None,
        watched_dirs=[str(temp_dir)],
        excluded_dirs=[],
    )
    assert monitor.is_running is False
    assert monitor._observer is None


def test_monitor_start_no_dirs():
    """Start with no watched dirs does not crash."""
    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    monitor = DirectoryMonitor(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: None,
        watched_dirs=[],
        excluded_dirs=[],
    )
    monitor.start()
    assert monitor.is_running is False


def test_monitor_start_missing_dir(temp_dir, caplog):
    """Start with a missing dir skips it gracefully (observer still starts)."""
    missing = temp_dir / "does_not_exist"
    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    monitor = DirectoryMonitor(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: None,
        watched_dirs=[str(missing)],
        excluded_dirs=[],
    )
    monitor.start()
    # Observer starts even if no dirs are scheduled; stop it cleanly.
    monitor.stop()
    assert monitor.is_running is False


def test_monitor_start_and_stop(temp_dir):
    """Start on a real dir, then stop gracefully."""
    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    monitor = DirectoryMonitor(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: None,
        watched_dirs=[str(temp_dir)],
        excluded_dirs=[],
    )
    monitor.start()
    assert monitor.is_running is True
    assert monitor._observer is not None
    monitor.stop()
    assert monitor.is_running is False


def test_monitor_stop_without_start(temp_dir):
    """stop() before start() does not crash."""
    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    monitor = DirectoryMonitor(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: None,
        watched_dirs=[str(temp_dir)],
        excluded_dirs=[],
    )
    monitor.stop()  # should not raise
    assert monitor.is_running is False
