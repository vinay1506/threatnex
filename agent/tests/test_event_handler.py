"""THREATNEX — agent event handler tests.

Verifies DebounceCache, exclusion logic, and symlink boundary checks using
harmless temporary files. No watchdog observer is started.
"""

from pathlib import Path

import pytest

from app.event_builder import EventBuilder, FileDetectedEvent
from app.event_handler import DebounceCache, FileEventHandler
from app.file_hasher import FileHasher, HashResult
from app.metadata import FileMetadata, MetadataCollector


def test_debounce_cache_suppress_duplicate():
    """Events within the window are suppressed."""
    cache = DebounceCache(window_seconds=60)
    assert cache.should_process("/tmp/file.txt") is True
    assert cache.should_process("/tmp/file.txt") is False  # within window
    assert cache.should_process("/tmp/other.txt") is True   # different path


def test_debounce_cache_expire():
    """Events outside the window are processed."""
    import time
    cache = DebounceCache(window_seconds=0.05)
    assert cache.should_process("/tmp/file.txt") is True
    assert cache.should_process("/tmp/file.txt") is False
    time.sleep(0.1)
    assert cache.should_process("/tmp/file.txt") is True  # expired


def test_is_excluded_under_excluded_dir(temp_dir):
    """_is_excluded returns True for paths under an excluded directory."""
    excluded = temp_dir / "excluded"
    excluded.mkdir()
    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    handler = FileEventHandler(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: None,
        excluded_dirs=[str(excluded)],
    )

    assert handler._is_excluded(excluded / "sub" / "file.txt") is True
    assert handler._is_excluded(temp_dir / "other.txt") is False


def test_is_symlink_outside_boundary(temp_dir):
    """_is_symlink_outside_boundary detects symlinks escaping the watch root."""
    watch_root = temp_dir / "root"
    watch_root.mkdir()
    outside = temp_dir / "outside"
    outside.mkdir()
    target_file = outside / "secret.txt"
    target_file.write_text("secret", encoding="utf-8")

    # Symlink inside watch root pointing outside.
    symlink = watch_root / "link.txt"
    symlink.symlink_to(target_file)

    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    handler = FileEventHandler(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: None,
        excluded_dirs=[],
    )

    assert handler._is_symlink_outside_boundary(symlink, watch_root) is True


def test_process_skips_directory(tmp_path, monkeypatch):
    """_process ignores directory events."""
    from watchdog.events import DirCreatedEvent
    builder = EventBuilder(endpoint_id="ep", agent_id="tok")
    hasher = FileHasher()
    collector = MetadataCollector(endpoint_id="ep")
    emitted = []
    handler = FileEventHandler(
        event_builder=builder,
        hasher=hasher,
        collector=collector,
        on_event=lambda e: emitted.append(e),
        excluded_dirs=[],
        debounce_interval=0,
        stability_interval=0,
        stability_checks=1,
    )

    event = DirCreatedEvent(str(tmp_path / "newdir"))
    handler._process(event)
    assert emitted == []  # nothing emitted for directories
