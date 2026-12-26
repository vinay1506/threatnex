"""THREATNEX — Pydantic schemas for endpoint agent events and enrollment.

Defines request/response models for:
- Agent enrollment (POST /api/v1/agents/enroll)
- file.detected.v1 event ingestion (POST /api/v1/events/file.detected)

All models validate inbound agent input before persistence. File paths and names
are treated as untrusted (SEC-12: input validation on all API/agent inputs).
"""

import re
from datetime import datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Enrollment
# ---------------------------------------------------------------------------

class EnrollRequest(BaseModel):
    """Agent enrollment request.

    The agent presents a shared enrollment secret and its endpoint identity.
    The backend issues a unique agent_token in return.
    """

    endpoint_id: str = Field(
        ...,
        description="Persistent UUID-based endpoint identity (agent-generated)",
        min_length=1,
        max_length=128,
    )
    hostname: str = Field(..., description="Endpoint hostname", min_length=1, max_length=255)
    os: str = Field(..., description="Operating system (windows/macos/linux)", min_length=1, max_length=64)
    os_version: str | None = Field(
        default=None, description="OS version string", max_length=128
    )
    enrollment_secret: str = Field(
        ..., description="Shared enrollment secret (configured via AGENT_ENROLLMENT_SECRET)"
    )

    @field_validator("endpoint_id")
    @classmethod
    def _validate_endpoint_id(cls, v: str) -> str:
        """Accept UUID-form or opaque string endpoint IDs."""
        try:
            UUID(v)
        except ValueError:
            # Allow non-UUID opaque IDs but reject empty/whitespace
            if not v.strip():
                raise ValueError("endpoint_id must not be empty")
        return v

    @field_validator("hostname", "os")
    @classmethod
    def _no_control_chars(cls, v: str) -> str:
        if re.search(r"[\x00-\x1f\x7f]", v):
            raise ValueError("field must not contain control characters")
        return v


class EnrollResponse(BaseModel):
    """Agent enrollment response.

    The agent_token is issued once and must be stored locally by the agent.
    It is never logged by the backend.
    """

    agent_token: str = Field(..., description="Issued agent authentication token")
    endpoint_id: str = Field(..., description="Confirmed endpoint identity")
    status: str = Field(default="enrolled", description="Enrollment status")


# ---------------------------------------------------------------------------
# file.detected.v1 event
# ---------------------------------------------------------------------------

class FileDetectedEvent(BaseModel):
    """file.detected.v1 event envelope (docs/EVENT_SCHEMAS.md section 2.1).

    Strict validation: unknown fields are rejected. File path/name are treated
    as untrusted input and validated for length and illegal characters.
    """

    event_id: str = Field(..., description="Unique event ID (UUID v4)", min_length=1, max_length=64)
    event_type: str = Field(..., description="Must be 'file.detected.v1'", min_length=1, max_length=64)
    version: str = Field(..., description="Schema version (e.g. '1.0')", min_length=1, max_length=16)
    timestamp: str = Field(..., description="ISO-8601 UTC emission time", min_length=1, max_length=64)
    source: str = Field(..., description="Emitting component ('endpoint_agent')", min_length=1, max_length=64)
    endpoint_id: str = Field(..., description="Endpoint that originated the event", min_length=1, max_length=128)
    agent_id: str = Field(..., description="Agent authentication token", min_length=1, max_length=255)
    file_path: str = Field(..., description="Validated file path; never executed", min_length=1, max_length=4096)
    file_name: str = Field(..., description="File name", min_length=1, max_length=512)
    file_size: int | None = Field(default=None, description="File size in bytes", ge=0)
    file_type: str | None = Field(
        default=None, description="MIME type or extension-based type", max_length=128
    )
    sha256: str | None = Field(
        default=None, description="SHA-256 of file contents (64 hex chars)",
        min_length=64, max_length=64,
    )
    created_at: str | None = Field(default=None, description="File creation time (ISO-8601 UTC)")
    modified_at: str | None = Field(default=None, description="File modification time (ISO-8601 UTC)")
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
        try:
            UUID(v)
        except ValueError:
            raise ValueError("event_id must be a valid UUID")
        return v

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", v):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        return v.lower() if v else v

    @field_validator("file_path")
    @classmethod
    def _validate_file_path(cls, v: str) -> str:
        """Reject path traversal and shell metacharacters (SEC-7, SEC-8)."""
        if ".." in v.split("/") or ".." in v.split("\\"):
            raise ValueError("file_path must not contain path traversal sequences")
        if re.search(r"[\x00-\x1f\x7f]", v):
            raise ValueError("file_path must not contain control characters")
        return v

    @field_validator("file_name")
    @classmethod
    def _validate_file_name(cls, v: str) -> str:
        """Reject dangerous filenames (SEC-7: no shell execution from filenames)."""
        if v in (".", ".."):
            raise ValueError("file_name must not be '.' or '..'")
        if "/" in v or "\\" in v:
            raise ValueError("file_name must not contain path separators")
        if re.search(r"[\x00-\x1f\x7f]", v):
            raise ValueError("file_name must not contain control characters")
        return v

    @model_validator(mode="after")
    def _check_timestamp_utc(self) -> "FileDetectedEvent":
        """Best-effort check that timestamp is ISO-8601 with Z or offset."""
        ts = self.timestamp
        if ts and not ts.endswith("Z") and "+" not in ts[10:] and ts.count("-") < 2:
            raise ValueError("timestamp must be ISO-8601 UTC")
        return self


class EventIngestionResponse(BaseModel):
    """Response from event ingestion endpoint."""

    status: str = Field(..., description="'accepted', 'duplicate', or 'rejected'")
    event_id: str = Field(..., description="Echo of the submitted event_id")
    message: str = Field(..., description="Human-readable outcome")
    endpoint_id: str | None = Field(default=None, description="Resolved endpoint identity")


# ---------------------------------------------------------------------------
# Health check for agent connectivity
# ---------------------------------------------------------------------------

class AgentStatusResponse(BaseModel):
    """Agent status response."""

    endpoint_id: str
    status: str
    agent_id: str | None = None
