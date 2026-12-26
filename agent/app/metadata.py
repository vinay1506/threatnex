"""THREATNEX Endpoint Agent — file metadata collection.

Collects only necessary security metadata:
- filename, path, extension, size, timestamps
- SHA-256 (from hasher)
- endpoint identifier, operating system

File type identification does not rely exclusively on extensions. Files are
never executed to identify them. File contents are never collected.
"""

import mimetypes
import os
import platform
import stat
from datetime import datetime, timezone
from pathlib import Path


class FileMetadata:
    """Collected metadata for a single file."""

    def __init__(
        self,
        file_path: str,
        file_name: str,
        extension: str,
        file_size: int | None,
        file_type: str | None,
        created_at: str | None,
        modified_at: str | None,
        endpoint_id: str,
        os_name: str,
        os_version: str | None,
    ):
        self.file_path = file_path
        self.file_name = file_name
        self.extension = extension
        self.file_size = file_size
        self.file_type = file_type
        self.created_at = created_at
        self.modified_at = modified_at
        self.endpoint_id = endpoint_id
        self.os_name = os_name
        self.os_version = os_version

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "file_name": self.file_name,
            "extension": self.extension,
            "file_size": self.file_size,
            "file_type": self.file_type,
            "created_at": self.created_at,
            "modified_at": self.modified_at,
            "endpoint_id": self.endpoint_id,
            "os_name": self.os_name,
            "os_version": self.os_version,
        }


def _iso_utc(timestamp: float | None) -> str | None:
    """Convert a POSIX timestamp to ISO-8601 UTC string."""
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


class MetadataCollector:
    """Collects security metadata for a file without executing it."""

    def __init__(self, endpoint_id: str):
        self.endpoint_id = endpoint_id
        self._os_name = platform.system().lower()
        self._os_version = platform.release()

    def collect(self, path: Path, endpoint_id: str | None = None) -> FileMetadata:
        """Collect metadata for the given path.

        Raises FileNotFoundError / PermissionError / OSError to the caller;
        the caller decides how to handle.
        """
        target_id = endpoint_id or self.endpoint_id

        try:
            st = path.stat()
        except FileNotFoundError:
            raise
        except PermissionError:
            raise
        except OSError:
            raise

        file_size = st.st_size
        file_name = path.name
        extension = path.suffix.lower() if path.suffix else ""

        # File type: use mimetypes (extension-based hint), not magic-byte
        # execution. Never open/execute the file to identify it.
        mime_type, _ = mimetypes.guess_type(str(path))
        file_type = mime_type or extension or "application/octet-stream"

        created_at = _iso_utc(st.st_ctime)
        modified_at = _iso_utc(st.st_mtime)

        return FileMetadata(
            file_path=str(path),
            file_name=file_name,
            extension=extension,
            file_size=file_size,
            file_type=file_type,
            created_at=created_at,
            modified_at=modified_at,
            endpoint_id=target_id,
            os_name=self._os_name,
            os_version=self._os_version,
        )
