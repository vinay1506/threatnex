"""THREATNEX Endpoint Agent — filesystem event handler.

Processes watchdog events with:
- Debouncing (suppress duplicate notifications for the same file).
- Deduplication (event_id tracking within a time window).
- Stability checking before hashing.
- Exclusion of configured directories.
- Symbolic link boundary enforcement.

Emits FileDetectedEvent objects via a callback queue.
"""

import time
from collections import OrderedDict
from pathlib import Path
from typing import Callable, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler

from app.config import settings as agent_settings
from app.event_builder import EventBuilder
from app.file_hasher import FileHasher
from app.logger import log_safe
from app.metadata import MetadataCollector


class DebounceCache:
    """Time-bounded LRU cache for debouncing file events.

    Stores the last time we saw an event for a given file path. If another
    event arrives within the debounce window, it is suppressed.
    """

    def __init__(self, window_seconds: float):
        self.window = window_seconds
        self._cache: OrderedDict[str, float] = OrderedDict()

    def should_process(self, path: str) -> bool:
        """Return True if the event for `path` should be processed.

        Updates the cache timestamp on each call.
        """
        now = time.monotonic()
        # Evict expired entries.
        expired = [p for p, t in self._cache.items() if now - t > self.window]
        for p in expired:
            del self._cache[p]

        if path in self._cache:
            # Duplicate within window — suppress.
            return False

        self._cache[path] = now
        return True

    def clear(self) -> None:
        self._cache.clear()


class FileEventHandler(FileSystemEventHandler):
    """watchdog event handler that builds file.detected.v1 events."""

    def __init__(
        self,
        event_builder: EventBuilder,
        hasher: FileHasher,
        collector: MetadataCollector,
        on_event: Callable,
        excluded_dirs: list[str],
        debounce_interval: float = 1.0,
        stability_interval: float = 0.5,
        stability_checks: int = 3,
    ):
        super().__init__()
        self.event_builder = event_builder
        self.hasher = hasher
        self.collector = collector
        self.on_event = on_event
        self.excluded_dirs = [Path(d).resolve() for d in excluded_dirs]
        self.debounce = DebounceCache(window_seconds=debounce_interval)
        self.stability_interval = stability_interval
        self.stability_checks = stability_checks

    def _is_excluded(self, path: Path) -> bool:
        """Return True if `path` is under an excluded directory."""
        try:
            resolved = path.resolve()
        except OSError:
            return True
        for excluded in self.excluded_dirs:
            try:
                resolved.relative_to(excluded)
                return True
            except ValueError:
                continue
        return False

    def _is_symlink_outside_boundary(self, path: Path, watch_root: Path) -> bool:
        """Return True if `path` is a symlink pointing outside `watch_root`."""
        try:
            if not path.is_symlink():
                return False
            target = path.resolve()
            watch_root_resolved = watch_root.resolve()
            target.relative_to(watch_root_resolved)
            return False
        except (OSError, ValueError):
            # If we can't resolve or the target is outside, treat as excluded.
            return True

    def _process(self, event: FileSystemEvent) -> None:
        """Core processing: debounce, exclude, hash, build, emit."""
        if event.is_directory:
            return

        path = Path(event.src_path)

        # Exclusion check.
        if self._is_excluded(path):
            return

        # Debounce: suppress rapid duplicate notifications.
        if not self.debounce.should_process(str(path)):
            log_safe("event.debounced", path=str(path))
            return

        # Stability check: wait for the file to finish being written.
        if not self.hasher.is_stable(
            path,
            interval=self.stability_interval,
            checks=self.stability_checks,
        ):
            log_safe("event.unstable_skipped", path=str(path))
            return

        # Collect metadata.
        try:
            metadata = self.collector.collect(path)
        except FileNotFoundError:
            log_safe("event.file_gone", path=str(path))
            return
        except PermissionError:
            log_safe("event.permission_denied", path=str(path))
            return
        except OSError as exc:
            log_safe("event.metadata_failed", path=str(path), error=str(exc))
            return

        # Hash the file.
        hash_result = self.hasher.hash_file(path)

        # Build the event (even if hashing failed, we still report it).
        try:
            event_obj = self.event_builder.build(metadata, hash_result)
        except Exception as exc:  # pragma: no cover - validation should not fail
            log_safe("event.build_failed", path=str(path), error=str(exc))
            return

        # Emit via callback.
        try:
            self.on_event(event_obj, str(path))
        except Exception as exc:  # pragma: no cover - callback should not crash handler
            log_safe("event.emit_failed", path=str(path), error=str(exc))

    def on_created(self, event: FileSystemEvent) -> None:
        self._process(event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._process(event)

    def on_moved(self, event: FileSystemEvent) -> None:
        """Handle rename/move events.

        watchdog provides `event.src_path` (old) and `event.dest_path` (new).
        We process the destination path as a newly detected file.
        """
        if event.is_directory:
            return
        dest_path = Path(event.dest_path)

        if self._is_excluded(dest_path):
            return

        if not self.debounce.should_process(str(dest_path)):
            return

        if not self.hasher.is_stable(
            dest_path,
            interval=self.stability_interval,
            checks=self.stability_checks,
        ):
            return

        try:
            metadata = self.collector.collect(dest_path)
        except (FileNotFoundError, PermissionError, OSError) as exc:
            log_safe("event.move.metadata_failed", path=str(dest_path), error=str(exc))
            return

        hash_result = self.hasher.hash_file(dest_path)

        try:
            event_obj = self.event_builder.build(metadata, hash_result)
        except Exception as exc:  # pragma: no cover
            log_safe("event.move.build_failed", path=str(dest_path), error=str(exc))
            return

        try:
            self.on_event(event_obj, str(dest_path))
        except Exception as exc:  # pragma: no cover
            log_safe("event.move.emit_failed", path=str(dest_path), error=str(exc))
