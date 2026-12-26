"""THREATNEX Endpoint Agent — analysis data models.

Pydantic-validated models for static analysis features, indicators, and
results. These models describe structured metadata only — never file contents.
"""

from typing import Optional

from pydantic import BaseModel, Field, field_validator


class Indicator(BaseModel):
    """A single suspicious indicator detected during static analysis.

    Each indicator is explainable: it carries a unique rule id, a
    human-readable description, a severity, and the score it contributes.
    """

    rule_id: str = Field(..., description="Unique rule identifier (e.g. EXTENSION_MISMATCH)")
    name: str = Field(..., description="Human-readable rule name", min_length=1, max_length=128)
    description: str = Field(..., description="Explanation of what was detected", min_length=1, max_length=512)
    severity: str = Field(
        ...,
        description="Indicator severity: low, medium, high, or critical",
        min_length=1,
        max_length=16,
    )
    score_contribution: int = Field(
        ...,
        description="Points this indicator contributes to the risk score (0-100)",
        ge=0,
        le=100,
    )

    @field_validator("severity")
    @classmethod
    def _validate_severity(cls, v: str) -> str:
        allowed = {"low", "medium", "high", "critical"}
        if v.lower() not in allowed:
            raise ValueError("severity must be one of: low, medium, high, critical")
        return v.lower()


class FileTypeResult(BaseModel):
    """Result of magic-byte file type identification.

    The actual file type is determined from file signatures (magic bytes),
    never from the filename extension alone.
    """

    name: str = Field(..., description="Human-readable type name", min_length=1, max_length=128)
    mime_type: Optional[str] = Field(
        default=None, description="MIME type hint", max_length=128
    )
    category: str = Field(
        ...,
        description="Type category: executable, document, image, archive, script, text, unknown",
        min_length=1,
        max_length=32,
    )
    confidence: str = Field(
        ...,
        description="Identification confidence: high, medium, or low",
        min_length=1,
        max_length=16,
    )

    @field_validator("category")
    @classmethod
    def _validate_category(cls, v: str) -> str:
        allowed = {
            "executable",
            "document",
            "image",
            "archive",
            "script",
            "text",
            "unknown",
        }
        if v.lower() not in allowed:
            raise ValueError("category must be a valid file type category")
        return v.lower()

    @field_validator("confidence")
    @classmethod
    def _validate_confidence(cls, v: str) -> str:
        allowed = {"high", "medium", "low"}
        if v.lower() not in allowed:
            raise ValueError("confidence must be one of: high, medium, low")
        return v.lower()


class AnalysisFeatures(BaseModel):
    """Structured features extracted from a file for analysis.

    These are the inputs to the detection rules. The backend recalculates the
    authoritative score from these features; the agent's local score is
    advisory only.
    """

    event_id: str = Field(..., description="Referenced file.detected.v1 event id", min_length=1, max_length=64)
    sha256: Optional[str] = Field(
        default=None, description="SHA-256 of the file (64 hex chars)", min_length=64, max_length=64
    )
    file_type: str = Field(..., description="Magic-byte detected type name", min_length=1, max_length=128)
    file_type_mime: Optional[str] = Field(default=None, description="MIME type hint", max_length=128)
    file_type_category: str = Field(..., description="Type category", min_length=1, max_length=32)
    file_size: int = Field(..., description="File size in bytes", ge=0)
    extension: str = Field(..., description="Declared filename extension (lowercase, no dot)", max_length=32)
    entropy: Optional[float] = Field(
        default=None, description="Shannon entropy of a bounded sample (0.0-8.0)", ge=0.0, le=8.0
    )
    file_name: str = Field(..., description="File name", min_length=1, max_length=512)
    file_path: str = Field(..., description="File path (validated, never executed)", min_length=1, max_length=4096)
    indicators: list[Indicator] = Field(
        default_factory=list, description="Detected suspicious indicators"
    )
    score: int = Field(
        default=0, description="Deterministic risk score (0-100)", ge=0, le=100
    )
    classification: str = Field(
        default="unknown", description="Threat classification", min_length=1, max_length=32
    )
    explanation: str = Field(default="", description="Human-readable explanation", max_length=2048)

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            import re

            if not re.fullmatch(r"[0-9a-fA-F]{64}", v):
                raise ValueError("sha256 must be 64 hex characters")
            return v.lower()
        return v

    @field_validator("classification")
    @classmethod
    def _validate_classification(cls, v: str) -> str:
        allowed = {"low", "medium", "high", "critical", "unknown"}
        if v.lower() not in allowed:
            raise ValueError("classification must be one of: low, medium, high, critical, unknown")
        return v.lower()
