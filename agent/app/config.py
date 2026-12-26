"""THREATNEX Endpoint Agent configuration.

All settings are read from environment variables (and an optional `.env` file)
using Pydantic Settings. No secrets are stored in source code.
"""

from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings


class AgentSettings(BaseSettings):
    """Endpoint agent settings.

    Fields are read from environment variables. `model_config` points at the
    `.env` file located next to this package (i.e. `agent/.env`).
    """

    # --- Backend communication ---
    backend_url: str = Field(
        default="http://127.0.0.1:8080",
        description="Base URL of the THREATNEX backend API",
    )
    agent_version: str = Field(default="1.0.0", description="Agent software version")

    # --- Filesystem monitoring ---
    watched_dirs: str = Field(
        default="",
        description="Comma-separated list of directories to monitor",
    )
    excluded_dirs: str = Field(
        default="",
        description="Comma-separated list of directories to exclude",
    )

    # --- Identity persistence ---
    identity_dir: str = Field(
        default="~/.threatnex",
        description="Directory for persisting endpoint identity and agent token",
    )

    # --- Hashing ---
    max_file_size: int = Field(
        default=100 * 1024 * 1024,  # 100 MB
        description="Maximum file size to hash (bytes)",
    )
    hash_chunk_size: int = Field(
        default=1024 * 1024,  # 1 MB
        description="Chunk size for streaming SHA-256 (bytes)",
    )

    # --- File stability (avoid hashing partially written files) ---
    stability_interval: float = Field(
        default=0.5,
        description="Seconds between stability checks",
    )
    stability_checks: int = Field(
        default=3,
        description="Consecutive stable size checks required before hashing",
    )

    # --- Debouncing ---
    debounce_interval: float = Field(
        default=1.0,
        description="Seconds to debounce duplicate file events",
    )

    # --- Retry / delivery ---
    retry_max_attempts: int = Field(
        default=5,
        description="Maximum delivery retry attempts",
    )
    retry_base_delay: float = Field(
        default=2.0,
        description="Base delay for exponential backoff (seconds)",
    )

    # --- Local queue ---
    queue_db_path: str = Field(
        default="~/.threatnex/event_queue.db",
        description="Path to the SQLite persistent event queue",
    )
    queue_max_size: int = Field(
        default=10000,
        description="Maximum number of pending events in the local queue",
    )

    # --- Enrollment ---
    enrollment_secret: str = Field(
        default="changeme_enrollment_secret",
        description="Shared enrollment secret (must match backend AGENT_ENROLLMENT_SECRET)",
    )

    # --- Logging ---
    log_level: str = Field(default="INFO", description="Structured log level")

    # --- Static analysis (Phase 3) ---
    analysis_enabled: bool = Field(
        default=True,
        description="Enable static feature extraction and analysis submission",
    )
    analysis_entropy_limit: int = Field(
        default=64 * 1024,
        description="Maximum bytes read for entropy calculation",
    )

    @property
    def watched_dirs_list(self) -> list[str]:
        """Parse watched_dirs into a list, stripping whitespace and empties."""
        if not self.watched_dirs:
            return []
        return [d.strip() for d in self.watched_dirs.split(",") if d.strip()]

    @property
    def excluded_dirs_list(self) -> list[str]:
        """Parse excluded_dirs into a list."""
        if not self.excluded_dirs:
            return []
        return [d.strip() for d in self.excluded_dirs.split(",") if d.strip()]

    @property
    def identity_path(self) -> Path:
        """Path to the persisted endpoint identity file."""
        return Path(self.identity_dir).expanduser() / "endpoint_id"

    @property
    def token_path(self) -> Path:
        """Path to the persisted agent token file."""
        return Path(self.identity_dir).expanduser() / "agent_token"

    model_config = {
        "env_file": str(Path(__file__).resolve().parent.parent / ".env"),
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
        "extra": "ignore",
    }


settings = AgentSettings()
