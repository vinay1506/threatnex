"""THREATNEX Endpoint Agent — event builder for file.detected.v1.

Builds a strictly validated file.detected.v1 event (docs/EVENT_SCHEMAS.md
section 2.1) from file metadata and SHA-256 hash results. The agent defines
its own Pydantic model matching the backend schema so it remains standalone
(no runtime dependency on the backend package).
"""

import uuid
from datetime import datetime, timezone

from pydantic import BaseModel, Field, field_validator, model_validator
import re

from app.file_hasher import HashResult
from app.metadata import FileMetadata


class FileDetectedEvent(BaseModel):
    """file.detected.v1 event envelope (matches backend schema exactly)."""

    event_id: str = Field(..., min_length=1, max_length=64)
    event_type: str = Field(..., min_length=1, max_length=64)
    version: str = Field(..., min_length=1, max_length=16)
    timestamp: str = Field(..., min_length=1, max_length=64)
    source: str = Field(..., min_length=1, max_length=64)
    endpoint_id: str = Field(..., min_length=1, max_length=128)
    agent_id: str = Field(..., min_length=1, max_length=255)
    file_path: str = Field(..., min_length=1, max_length=4096)
    file_name: str = Field(..., min_length=1, max_length=512)
    file_size: int | None = Field(default=None, ge=0)
    file_type: str | None = Field(default=None, max_length=128)
    sha256: str | None = Field(default=None, min_length=64, max_length=64)
    created_at: str | None = Field(default=None)
    modified_at: str | None = Field(default=None)
    correlation_id: str | None = Field(default=None, max_length=128)

    @field_validator("event_type")
    @classmethod
    def _validate_event_type(cls, v: str) -> str:
        if v != "file.detected.v1":
            raise ValueError("event_type must be 'file.detected.v1'")
        return v

    @field_validator("version")
    @classmethod
    def _validate_version(cls, v: str) -> str:
        if v != "1.0":
            raise ValueError("version must be '1.0'")
        return v

    @field_validator("source")
    @classmethod
    def _validate_source(cls, v: str) -> str:
        if v != "endpoint_agent":
            raise ValueError("source must be 'endpoint_agent'")
        return v

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, v: str) -> str:
        import uuid as _uuid
        try:
            _uuid.UUID(v)
        except ValueError:
            raise ValueError("event_id must be a valid UUID")
        return v

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", v):
            raise ValueError("sha256 must be 64 hex characters")
        return v.lower() if v else v

    @field_validator("file_path")
    @classmethod
    def _validate_file_path(cls, v: str) -> str:
        if ".." in v.split("/") or ".." in v.split("\\"):
            raise ValueError("file_path must not contain path traversal")
        if re.search(r"[\x00-\x1f\x7f]", v):
            raise ValueError("file_path must not contain control characters")
        return v

    @field_validator("file_name")
    @classmethod
    def _validate_file_name(cls, v: str) -> str:
        if v in (".", ".."):
            raise ValueError("file_name must not be '.' or '..'")
        if "/" in v or "\\" in v:
            raise ValueError("file_name must not contain path separators")
        if re.search(r"[\x00-\x1f\x7f]", v):
            raise ValueError("file_name must not contain control characters")
        return v

    def to_json(self) -> str:
        return self.model_dump_json()


class EventBuilder:
    """Builds file.detected.v1 events."""

    def __init__(self, endpoint_id: str, agent_id: str):
        self.endpoint_id = endpoint_id
        self.agent_id = agent_id

    def build(
        self,
        metadata: FileMetadata,
        hash_result: HashResult,
        correlation_id: str | None = None,
    ) -> FileDetectedEvent:
        """Build a validated file.detected.v1 event."""
        event_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()

        sha256 = hash_result.sha256 if hash_result.success else None

        return FileDetectedEvent(
            event_id=event_id,
            event_type="file.detected.v1",
            version="1.0",
            timestamp=timestamp,
            source="endpoint_agent",
            endpoint_id=self.endpoint_id,
            agent_id=self.agent_id,
            file_path=metadata.file_path,
            file_name=metadata.file_name,
            file_size=metadata.file_size,
            file_type=metadata.file_type,
            sha256=sha256,
            created_at=metadata.created_at,
            modified_at=metadata.modified_at,
            correlation_id=correlation_id,
        )

    def build_failure_event(
        self,
        metadata: FileMetadata,
        error: str,
        correlation_id: str | None = None,
    ) -> FileDetectedEvent:
        """Build an event for a file that could not be hashed."""
        hash_result = HashResult(success=False, error=error)
        return self.build(metadata, hash_result, correlation_id=correlation_id)
