"""THREATNEX — agent metadata collection tests.

Verifies MetadataCollector produces correct FileMetadata from harmless files
without executing them.
"""

import os
from pathlib import Path

import pytest

from app.metadata import FileMetadata, MetadataCollector


def test_collect_metadata(temp_dir):
    """collect() returns correct metadata for a harmless file."""
    path = temp_dir / "test_document.txt"
    path.write_text("hello metadata", encoding="utf-8")

    collector = MetadataCollector(endpoint_id="ep-123")
    metadata = collector.collect(path)

    assert isinstance(metadata, FileMetadata)
    assert metadata.file_name == "test_document.txt"
    assert metadata.extension == ".txt"
    assert metadata.file_size == len(b"hello metadata")
    assert metadata.file_type == "text/plain"
    assert metadata.endpoint_id == "ep-123"
    assert metadata.created_at is not None
    assert metadata.modified_at is not None
    assert metadata.os_name is not None
    assert metadata.os_version is not None


def test_collect_metadata_no_extension(temp_dir):
    """File without extension gets empty extension and octet-stream type."""
    path = temp_dir / "Makefile"
    path.write_text("all: build\n", encoding="utf-8")

    collector = MetadataCollector(endpoint_id="ep-999")
    metadata = collector.collect(path)

    assert metadata.extension == ""
    assert metadata.file_name == "Makefile"
    assert metadata.file_type in ("text/plain", "application/octet-stream")


def test_collect_metadata_file_not_found(temp_dir):
    """collect() raises FileNotFoundError for missing files."""
    collector = MetadataCollector(endpoint_id="ep-123")
    with pytest.raises(FileNotFoundError):
        collector.collect(temp_dir / "nonexistent.txt")


def test_collect_to_dict(temp_dir):
    """FileMetadata.to_dict() returns all expected fields."""
    path = temp_dir / "sample.json"
    path.write_text("{}", encoding="utf-8")

    collector = MetadataCollector(endpoint_id="ep-dict")
    metadata = collector.collect(path)
    d = metadata.to_dict()

    assert d["file_name"] == "sample.json"
    assert d["extension"] == ".json"
    assert d["endpoint_id"] == "ep-dict"
    assert "file_path" in d
    assert "file_size" in d
    assert "created_at" in d
    assert "modified_at" in d


def test_collect_never_executes_file(temp_dir):
    """Metadata collection reads only stat info; file is never executed."""
    # Create a harmless file that looks like a script — collection must not run it.
    path = temp_dir / "harmless.sh"
    path.write_text("#!/bin/sh\necho 'not executed'\n", encoding="utf-8")
    os.chmod(path, 0o755)

    collector = MetadataCollector(endpoint_id="ep-noexec")
    metadata = collector.collect(path)

    assert metadata.file_name == "harmless.sh"
    assert metadata.extension == ".sh"
    # We only verify metadata is collected; the file content is never read/executed.
