"""THREATNEX Endpoint Agent — persistent endpoint identity.

Every installed agent has a UUID-based endpoint identity that is:
- Generated once during initial enrollment.
- Persisted locally and reused after restarts.
- Never regenerated on every startup.

This file manages reading/writing the identity to disk.
"""

import os
import uuid
from pathlib import Path

from app.logger import log_safe


class EndpointIdentity:
    """Manages the persistent UUID-based endpoint identity."""

    def __init__(self, identity_path: Path):
        self.identity_path = identity_path

    def load(self) -> str | None:
        """Load the persisted endpoint identity, or None if not yet enrolled."""
        try:
            if not self.identity_path.exists():
                return None
            identity = self.identity_path.read_text(encoding="utf-8").strip()
            if not identity:
                return None
            # Validate it is a UUID.
            uuid.UUID(identity)
            return identity
        except (ValueError, OSError) as exc:
            log_safe("identity.load_failed", error=str(exc))
            return None

    def save(self, endpoint_id: str) -> None:
        """Persist the endpoint identity to disk with restricted permissions."""
        # Validate before writing.
        uuid.UUID(endpoint_id)
        self.identity_path.parent.mkdir(parents=True, exist_ok=True)
        self.identity_path.write_text(endpoint_id + "\n", encoding="utf-8")
        # Restrict to owner read/write only.
        try:
            os.chmod(self.identity_path, 0o600)
        except OSError:
            pass
        log_safe("identity.saved")

    def generate(self) -> str:
        """Generate a new UUID v4 endpoint identity."""
        return str(uuid.uuid4())


class AgentToken:
    """Manages the persisted agent authentication token."""

    def __init__(self, token_path: Path):
        self.token_path = token_path

    def load(self) -> str | None:
        """Load the persisted agent token, or None if not yet enrolled."""
        try:
            if not self.token_path.exists():
                return None
            return self.token_path.read_text(encoding="utf-8").strip() or None
        except OSError as exc:
            log_safe("token.load_failed", error=str(exc))
            return None

    def save(self, token: str) -> None:
        """Persist the agent token to disk with restricted permissions."""
        self.token_path.parent.mkdir(parents=True, exist_ok=True)
        self.token_path.write_text(token + "\n", encoding="utf-8")
        try:
            os.chmod(self.token_path, 0o600)
        except OSError:
            pass
        log_safe("token.saved")

    def clear(self) -> None:
        """Remove the persisted token (e.g. on re-enrollment)."""
        try:
            if self.token_path.exists():
                self.token_path.unlink()
        except OSError:
            pass
