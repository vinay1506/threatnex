"""THREATNEX — agent event queue tests.

Verifies SQLite-backed bounded queue operations using a temporary database.
"""

import os
import tempfile
from pathlib import Path

import pytest

from app.queue import EventQueue


@pytest.fixture
def queue(temp_dir):
    """Provide an EventQueue backed by a temp database."""
    q = EventQueue(db_path=temp_dir / "queue.db", max_size=5)
    yield q
    q.close()


def test_push_and_pop(queue):
    """push() then pop() returns the event in FIFO order."""
    assert queue.push("e1", '{"a":1}') is True
    assert queue.push("e2", '{"a":2}') is True
    assert queue.size() == 2

    eid, payload = queue.pop()
    assert eid == "e1"
    assert payload == '{"a":1}'
    assert queue.size() == 1

    eid, payload = queue.pop()
    assert eid == "e2"
    assert queue.size() == 0


def test_pop_empty_queue(queue):
    """pop() on empty queue returns None."""
    assert queue.pop() is None


def test_queue_bounded_drops_oldest(queue):
    """When full, push() drops the oldest event."""
    for i in range(5):
        assert queue.push(f"e{i}", f"payload-{i}") is True
    assert queue.size() == 5

    # Push one more — should drop the oldest (e0).
    assert queue.push("e6", "payload-6") is True
    assert queue.size() == 5

    eid, _ = queue.pop()
    assert eid == "e1"  # e0 was dropped


def test_acknowledge_and_increment_attempts(queue):
    """acknowledge() removes; increment_attempts() bumps counter."""
    queue.push("e1", "payload-1")
    queue.increment_attempts("e1")
    queue.increment_attempts("e1")
    queue.acknowledge("e1")
    assert queue.size() == 0


def test_requeue(queue):
    """requeue() replaces existing entry and sets attempts=1."""
    queue.push("e1", "old-payload")
    queue.requeue("e1", "new-payload")
    eid, payload = queue.pop()
    assert eid == "e1"
    assert payload == "new-payload"
