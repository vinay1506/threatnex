"""THREATNEX Endpoint Agent — filesystem monitor.

Wraps watchdog's Observer to monitor explicitly configured directories.
Does not monitor the entire OS by default. Does not follow symlinks outside
configured roots. Provides graceful start/shutdown.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from watchdog.observers import Observer

from app.config import settings as agent_settings
from app.event_builder import EventBuilder
from app.event_handler import FileEventHandler
from app.file_hasher import FileHasher
from app.logger import log_safe
from app.metadata import MetadataCollector


class DirectoryMonitor:
    """Manages watchdog observers for configured directories."""

    def __init__(
        self,
        event_builder: EventBuilder,
        hasher: FileHasher,
        collector: MetadataCollector,
        on_event: Callable,
        watched_dirs: Optional[list[str]] = None,
        excluded_dirs: Optional[list[str]] = None,
        debounce_interval: float = 1.0,
        stability_interval: float = 0.5,
        stability_checks: int = 3,
    ):
        self.event_builder = event_builder
        self.hasher = hasher
        self.collector = collector
        self.on_event = on_event
        self.watched_dirs = watched_dirs or agent_settings.watched_dirs_list
        self.excluded_dirs = excluded_dirs or agent_settings.excluded_dirs_list
        self.debounce_interval = debounce_interval
        self.stability_interval = stability_interval
        self.stability_checks = stability_checks
        self._observer: Optional[Observer] = None
        self._handler: Optional[FileEventHandler] = None
        self._running = False

    def start(self) -> None:
        """Start watching all configured directories."""
        if self._running:
            log_safe("monitor.already_running")
            return

        if not self.watched_dirs:
            log_safe("monitor.no_watched_dirs")
            return

        self._handler = FileEventHandler(
            event_builder=self.event_builder,
            hasher=self.hasher,
            collector=self.collector,
            on_event=self.on_event,
            excluded_dirs=self.excluded_dirs,
            debounce_interval=self.debounce_interval,
            stability_interval=self.stability_interval,
            stability_checks=self.stability_checks,
        )

        self._observer = Observer()
        for dir_path in self.watched_dirs:
            path = Path(dir_path).expanduser()
            if not path.exists():
                log_safe("monitor.watch_dir_missing", path=str(path))
                continue
            if not path.is_dir():
                log_safe("monitor.watch_dir_not_dir", path=str(path))
                continue
            # watchdog's Observer does not follow symlinks by default for the
            # watched path itself; recursive=True watches nested directories.
            self._observer.schedule(self._handler, str(path), recursive=True)
            log_safe("monitor.watching", path=str(path))

        self._observer.start()
        self._running = True
        log_safe("monitor.started", dirs=len(self.watched_dirs))

    def stop(self) -> None:
        """Gracefully stop the observer."""
        if self._observer is not None and self._running:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._running = False
            log_safe("monitor.stopped")

    @property
    def is_running(self) -> bool:
        return self._running
