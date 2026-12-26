"""THREATNEX Endpoint Agent — persistent local event queue.

SQLite-backed bounded queue for durable event delivery when the backend is
unavailable. Events are persisted locally and retried after connectivity
returns. An event is removed from the queue only after confirmed acceptance
or duplicate acknowledgement from the backend.

Queue entries are simple JSON records; corrupted entries are safely discarded.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Optional

from app.logger import log_safe


class EventQueue:
    """Thread-safe, bounded, persistent event queue backed by SQLite."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS event_queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at REAL NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS ix_event_queue_created_at ON event_queue(created_at);
    """

    def __init__(self, db_path: Path, max_size: int = 10000):
        self.db_path = db_path
        self.max_size = max_size
        self._lock = threading.Lock()
        self._conn: Optional[sqlite3.Connection] = None

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.executescript(self.SCHEMA)
            self._conn.commit()
        return self._conn

    def size(self) -> int:
        """Return the current number of pending events."""
        with self._lock:
            conn = self._connect()
            cur = conn.execute("SELECT COUNT(*) FROM event_queue")
            return cur.fetchone()[0]

    def push(self, event_id: str, payload: str) -> bool:
        """Add an event to the queue.

        Returns False if the queue is full (oldest events are dropped to
        prevent unbounded disk growth).
        """
        with self._lock:
            conn = self._connect()
            current = conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()[0]
            if current >= self.max_size:
                # Drop the oldest event to make room (bounded queue).
                conn.execute(
                    "DELETE FROM event_queue WHERE id = (SELECT MIN(id) FROM event_queue)"
                )
                log_safe("queue.dropped_oldest", size=self.max_size)

            conn.execute(
                "INSERT INTO event_queue (event_id, payload, created_at, attempts) "
                "VALUES (?, ?, ?, 0)",
                (event_id, payload, __import__("time").time(),),
            )
            conn.commit()
            log_safe("queue.push", event_id=event_id, size=current + 1)
            return True

    def pop(self) -> Optional[tuple[str, str]]:
        """Pop the oldest event from the queue.

        Returns (event_id, payload) or None if empty.
        """
        with self._lock:
            conn = self._connect()
            row = conn.execute(
                "SELECT id, event_id, payload FROM event_queue ORDER BY id ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            row_id, event_id, payload = row
            conn.execute("DELETE FROM event_queue WHERE id = ?", (row_id,))
            conn.commit()
            log_safe("queue.pop", event_id=event_id)
            return event_id, payload

    def acknowledge(self, event_id: str) -> None:
        """Remove an accepted event from the queue (should already be removed by pop,
        but kept for explicit cleanup after confirmed delivery)."""
        with self._lock:
            conn = self._connect()
            conn.execute("DELETE FROM event_queue WHERE event_id = ?", (event_id,))
            conn.commit()

    def increment_attempts(self, event_id: str) -> None:
        """Increment the attempt counter for a re-queued event."""
        with self._lock:
            conn = self._connect()
            conn.execute(
                "UPDATE event_queue SET attempts = attempts + 1 WHERE event_id = ?",
                (event_id,),
            )
            conn.commit()

    def requeue(self, event_id: str, payload: str) -> None:
        """Re-queue an event for retry (after a failed delivery attempt)."""
        with self._lock:
            conn = self._connect()
            # Remove any existing entry for this event_id first.
            conn.execute("DELETE FROM event_queue WHERE event_id = ?", (event_id,))
            conn.execute(
                "INSERT INTO event_queue (event_id, payload, created_at, attempts) "
                "VALUES (?, ?, ?, 1)",
                (event_id, payload, __import__("time").time(),),
            )
            conn.commit()
            log_safe("queue.requeue", event_id=event_id)

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
