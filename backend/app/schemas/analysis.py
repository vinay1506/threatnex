"""THREATNEX — Pydantic schemas for file analysis (Phase 3).

Defines request/response models for:
- POST /api/v1/analysis/submit — submit structured analysis features
- GET /api/v1/analysis/{analysis_id} — retrieve an analysis by id
- GET /api/v1/analysis/hash/{sha256} — retrieve analysis history for a hash

All inbound data is validated before the authoritative backend rule evaluation.
The backend never trusts endpoint-provided risk scores or classifications.
"""

import re
from datetime import datetime
from typing import Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Shared indicator model
# ---------------------------------------------------------------------------

class IndicatorIn(BaseModel):
    """A single suspicious indicator (advisory, from the agent).

    The backend recomputes indicators authoritatively from the submitted
    features; agent-supplied indicators are not trusted for scoring.
    """

    rule_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field(..., min_length=1, max_length=512)
    severity: str = Field(..., min_length=1, max_length=16)
    score_contribution: int = Field(ge=0, le=100)


class IndicatorOut(IndicatorIn):
    """Indicator returned to the caller (includes rule evaluation note).

    Backend-synthesized indicators may carry a placeholder description, so the
    description is optional here even though agent-submitted indicators require
    one.
    """

    source: str = Field(default="backend", description="Who evaluated the rule")
    description: str = Field(default="", max_length=512)


# ---------------------------------------------------------------------------
# Analysis submission (agent -> backend)
# ---------------------------------------------------------------------------

class AnalysisSubmitRequest(BaseModel):
    """Structured analysis features submitted by an endpoint agent.

    The agent sends features only — never file contents, never its own
    authoritative score. The backend recalculates indicators, score, and
    classification from these features.
    """

    event_id: str = Field(
        ...,
        description="Referenced file.detected.v1 event id (UUID)",
        min_length=1,
        max_length=64,
    )
    sha256: str = Field(
        ...,
        description="SHA-256 of the file (64 lowercase hex chars)",
        min_length=64,
        max_length=64,
    )
    file_type: str = Field(
        ...,
        description="Magic-byte detected type name",
        min_length=1,
        max_length=128,
    )
    file_type_mime: Optional[str] = Field(
        default=None, description="MIME type hint", max_length=128
    )
    file_type_category: str = Field(
        ...,
        description="Type category: executable, document, image, archive, script, text, unknown",
        min_length=1,
        max_length=32,
    )
    file_size: int = Field(..., description="File size in bytes", ge=0)
    extension: str = Field(
        default="", description="Declared filename extension (lowercase, no dot)", max_length=32
    )
    entropy: Optional[float] = Field(
        default=None, description="Shannon entropy of bounded sample (0.0-8.0)", ge=0.0, le=8.0
    )
    file_name: str = Field(..., description="File name", min_length=1, max_length=512)
    file_path: str = Field(
        ...,
        description="File path (validated, never executed)",
        min_length=1,
        max_length=4096,
    )
    indicators: list[IndicatorIn] = Field(
        default_factory=list,
        description="Advisory indicators from the agent (not trusted for scoring)",
    )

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
    def _validate_sha256(cls, v: str) -> str:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", v):
            raise ValueError("sha256 must be 64 hex characters")
        return v.lower()

    @field_validator("file_type_category")
    @classmethod
    def _validate_category(cls, v: str) -> str:
        allowed = {
            "executable", "document", "image", "archive",
            "script", "text", "unknown",
        }
        if v.lower() not in allowed:
            raise ValueError("file_type_category must be a valid category")
        return v.lower()

    @field_validator("file_path")
    @classmethod
    def _validate_file_path(cls, v: str) -> str:
        if ".." in v.split("/") or ".." in v.split("\\"):
            raise ValueError("file_path must not contain path traversal sequences")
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


# ---------------------------------------------------------------------------
# Analysis retrieval responses
# ---------------------------------------------------------------------------

class AnalysisResultOut(BaseModel):
    """A persisted analysis result returned to the caller."""

    analysis_id: str = Field(..., description="Analysis id (UUID)")
    event_id: str = Field(..., description="Referenced file event id")
    endpoint_id: str = Field(..., description="Endpoint that owns the event")
    sha256: Optional[str] = Field(default=None, description="SHA-256 of the file")
    status: str = Field(..., description="Analysis status: completed, unsupported, too_large, unavailable, failed")
    file_type: Optional[str] = Field(default=None, description="Magic-byte detected type")
    file_type_category: Optional[str] = Field(default=None, description="Type category")
    overall_risk: str = Field(..., description="Threat classification: low, medium, high, critical, unknown")
    score: int = Field(..., description="Deterministic risk score (0-100)")
    indicators: list[IndicatorOut] = Field(default_factory=list, description="Backend-evaluated indicators")
    rule_ids: list[str] = Field(default_factory=list, description="Rule ids that contributed")
    explanation: str = Field(default="", description="Human-readable explanation")
    created_at: datetime = Field(..., description="Analysis timestamp (UTC)")


# ---------------------------------------------------------------------------
# Internal analysis result (service layer)
# ---------------------------------------------------------------------------

class AnalysisOutcome(BaseModel):
    """Outcome of backend-authoritative analysis."""

    status: str = Field(..., description="completed / unsupported / too_large / unavailable / failed")
    file_type: Optional[str] = None
    file_type_category: Optional[str] = None
    overall_risk: str = "unknown"
    score: int = Field(default=0, ge=0, le=100)
    indicators: list[IndicatorOut] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    explanation: str = ""
    analysis_details: dict = Field(default_factory=dict)
