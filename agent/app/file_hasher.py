"""THREATNEX Endpoint Agent — SHA-256 file hashing engine.

Streaming, chunk-based SHA-256 hashing with:
- Configurable maximum file size (no loading entire files into memory).
- File stability checking (wait for size to settle before hashing).
- Safe handling of missing files, permission failures, and files modified
  during hashing.
- Never modifies the original file.
"""

import hashlib
import os
import time
from pathlib import Path

from app.logger import log_safe


class HashResult:
    """Outcome of a hashing attempt."""

    def __init__(
        self,
        sha256: str | None = None,
        success: bool = False,
        error: str | None = None,
        file_size: int | None = None,
    ):
        self.sha256 = sha256
        self.success = success
        self.error = error
        self.file_size = file_size

    def __repr__(self) -> str:  # pragma: no cover
        if self.success:
            return f"<HashResult success=True size={self.file_size}>"
        return f"<HashResult success=False error={self.error!r}>"


class FileHasher:
    """Streaming SHA-256 hasher with stability and size guards."""

    def __init__(
        self,
        chunk_size: int = 1024 * 1024,
        max_file_size: int = 100 * 1024 * 1024,
    ):
        self.chunk_size = chunk_size
        self.max_file_size = max_file_size

    def is_stable(
        self,
        path: Path,
        interval: float = 0.5,
        checks: int = 3,
    ) -> bool:
        """Return True if the file's size has remained constant across `checks`
        consecutive reads spaced `interval` seconds apart.

        This avoids hashing a file that is still being written.
        """
        try:
            previous_size = None
            for _ in range(checks):
                try:
                    current_size = path.stat().st_size
                except OSError:
                    return False
                if previous_size is not None and current_size != previous_size:
                    return False
                previous_size = current_size
                time.sleep(interval)
            return True
        except OSError:
            return False

    def hash_file(self, path: Path) -> HashResult:
        """Compute SHA-256 of a file using streaming chunk reads.

        Never loads the entire file into memory. Returns a HashResult with
        either the hex digest or an error description.
        """
        try:
            stat = path.stat()
        except FileNotFoundError:
            log_safe("hash.file_not_found", path=str(path))
            return HashResult(success=False, error="file_not_found")
        except PermissionError:
            log_safe("hash.permission_denied", path=str(path))
            return HashResult(success=False, error="permission_denied")
        except OSError as exc:
            log_safe("hash.stat_failed", path=str(path), error=str(exc))
            return HashResult(success=False, error="stat_failed")

        file_size = stat.st_size

        if file_size > self.max_file_size:
            log_safe(
                "hash.file_too_large",
                path=str(path),
                size=file_size,
                max_size=self.max_file_size,
            )
            return HashResult(
                success=False,
                error="file_exceeds_max_size",
                file_size=file_size,
            )

        if file_size == 0:
            # Empty file: SHA-256 of empty input.
            return HashResult(
                success=True,
                sha256=hashlib.sha256(b"").hexdigest(),
                file_size=0,
            )

        try:
            hasher = hashlib.sha256()
            bytes_read = 0
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(self.chunk_size)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    bytes_read += len(chunk)
                    # Detect if the file grew while we were reading.
                    try:
                        current_size = path.stat().st_size
                    except OSError:
                        return HashResult(
                            success=False,
                            error="file_removed_during_hash",
                            file_size=bytes_read,
                        )
                    if current_size != file_size:
                        log_safe(
                            "hash.file_modified_during_hash",
                            path=str(path),
                            initial_size=file_size,
                            current_size=current_size,
                        )
                        return HashResult(
                            success=False,
                            error="file_modified_during_hash",
                            file_size=bytes_read,
                        )
        except PermissionError:
            log_safe("hash.permission_denied_read", path=str(path))
            return HashResult(success=False, error="permission_denied", file_size=file_size)
        except OSError as exc:
            log_safe("hash.read_error", path=str(path), error=str(exc))
            return HashResult(success=False, error="read_error", file_size=file_size)

        sha256 = hasher.hexdigest()
        log_safe("hash.computed", path=str(path), size=file_size)
        return HashResult(success=True, sha256=sha256, file_size=file_size)
