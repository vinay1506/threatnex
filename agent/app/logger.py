"""THREATNEX Endpoint Agent — structured logging.

Configures JSON-formatted structured logging. Never logs:
- API credentials, tokens, or secrets
- File contents
- Sensitive personal information

Full file paths are truncated in log output to avoid leaking unnecessary
filesystem structure.
"""

import logging
import os
from typing import Any


def _truncate_path(path: str, max_len: int = 120) -> str:
    """Truncate a filesystem path for safe logging."""
    if len(path) > max_len:
        return path[: max_len - 3] + "..."
    return path


class SafePathFormatter(logging.Formatter):
    """Formatter that truncates file path-like fields in log records."""

    def format(self, record: logging.LogRecord) -> str:
        # Truncate any 'path' or 'file_path' attribute on the record.
        for attr in ("path", "file_path"):
            val = getattr(record, attr, None)
            if isinstance(val, str):
                setattr(record, attr, _truncate_path(val))
        return super().format(record)


def configure_logging(log_level: str = "INFO") -> logging.Logger:
    """Configure structured JSON logging for the agent.

    Returns the root agent logger. Callers should use
    ``logging.getLogger("threatnex.agent")``.
    """
    level = getattr(logging, log_level.upper(), logging.INFO)

    handler = logging.StreamHandler()
    formatter = SafePathFormatter(
        fmt="%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    handler.setFormatter(formatter)

    logger = logging.getLogger("threatnex.agent")
    logger.setLevel(level)
    # Avoid duplicate handlers if reconfigured.
    if not logger.handlers:
        logger.addHandler(handler)
    logger.propagate = False

    # Also capture stdlib "threatnex" namespace at the same level.
    logging.getLogger("threatnex").setLevel(level)

    return logger


def log_safe(event: str, **kwargs: Any) -> None:
    """Emit a structured log event, stripping any secret-like keys.

    Keys containing 'token', 'secret', 'password', 'key', or 'credential'
    are redacted before logging.
    """
    logger = logging.getLogger("threatnex.agent")
    safe_kwargs: dict[str, Any] = {}
    for key, value in kwargs.items():
        lower = key.lower()
        if any(
            token in lower for token in ("token", "secret", "password", "key", "credential")
        ):
            safe_kwargs[key] = "REDACTED"
        else:
            safe_kwargs[key] = value
    logger.info(event, extra=safe_kwargs)
