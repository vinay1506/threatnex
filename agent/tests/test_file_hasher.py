"""THREATNEX — agent file hasher tests.

Verifies streaming SHA-256 hashing, max file size guard, and stability checking
using only harmless temporary files.
"""

import hashlib
import os
import tempfile
from pathlib import Path

import pytest

from app.file_hasher import FileHasher, HashResult


def _write_temp_file(content: bytes, suffix: str = ".txt") -> Path:
    fd, path = tempfile.mkstemp(suffix=suffix)
    try:
        os.write(fd, content)
        os.close(fd)
    except Exception:
        os.close(fd)
        os.unlink(path)
        raise
    return Path(path)


def test_hash_small_file():
    """Hashing a small file returns the correct SHA-256."""
    content = b"hello world"
    path = _write_temp_file(content)
    try:
        hasher = FileHasher()
        result = hasher.hash_file(path)
        assert result.success is True
        assert result.sha256 == hashlib.sha256(content).hexdigest()
        assert result.file_size == len(content)
    finally:
        path.unlink(missing_ok=True)


def test_hash_empty_file():
    """Hashing an empty file returns the SHA-256 of empty input."""
    path = _write_temp_file(b"")
    try:
        hasher = FileHasher()
        result = hasher.hash_file(path)
        assert result.success is True
        assert result.sha256 == hashlib.sha256(b"").hexdigest()
        assert result.file_size == 0
    finally:
        path.unlink(missing_ok=True)


def test_hash_file_not_found():
    """Hashing a missing file returns a failed HashResult."""
    hasher = FileHasher()
    result = hasher.hash_file(Path("/tmp/threatnex/does_not_exist_xyz.txt"))
    assert result.success is False
    assert result.error == "file_not_found"


def test_hash_max_file_size_guard():
    """Files larger than max_file_size are rejected without reading."""
    hasher = FileHasher(max_file_size=10)  # 10 bytes
    path = _write_temp_file(b"this file is too large")
    try:
        result = hasher.hash_file(path)
        assert result.success is False
        assert result.error == "file_exceeds_max_size"
        assert result.file_size > 10
    finally:
        path.unlink(missing_ok=True)


def test_hash_streaming_does_not_load_entire_file():
    """Hashing reads in chunks; verifier just confirms correctness and size."""
    content = b"A" * (5 * 1024 * 1024)  # 5 MB
    path = _write_temp_file(content)
    try:
        hasher = FileHasher(chunk_size=1024 * 1024)  # 1 MB chunks
        result = hasher.hash_file(path)
        assert result.success is True
        assert result.sha256 == hashlib.sha256(content).hexdigest()
        assert result.file_size == len(content)
    finally:
        path.unlink(missing_ok=True)


def test_hash_result_repr():
    """HashResult __repr__ works for success and failure cases."""
    success = HashResult(success=True, sha256="abc123", file_size=100)
    assert "success=True" in repr(success)
    failure = HashResult(success=False, error="file_not_found")
    assert "success=False" in repr(failure)
    assert "file_not_found" in repr(failure)


def test_is_stable_with_stable_file(temp_dir):
    """is_stable returns True for a file whose size doesn't change."""
    path = _write_temp_file(b"stable content")
    try:
        hasher = FileHasher()
        # Very short interval, 2 checks — size won't change.
        assert hasher.is_stable(path, interval=0.01, checks=2) is True
    finally:
        path.unlink(missing_ok=True)


def test_is_stable_with_missing_file():
    """is_stable returns False for a missing file."""
    hasher = FileHasher()
    assert hasher.is_stable(Path("/tmp/threatnex/does_not_exist_xyz.txt")) is False
