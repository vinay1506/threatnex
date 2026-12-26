"""THREATNEX — analysis_results table model.

Result of analyzing a file event. One analysis per file event.
"""

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import JSONB, DOUBLE_PRECISION
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class AnalysisResult(Base):
    __tablename__ = "analysis_results"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    file_event_id: Mapped[int] = mapped_column(
        ForeignKey("file_events.id", name="analysis_results_file_event_id_fk"),
        nullable=False,
        unique=True,
        index=True,
    )
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=True)
    pe_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    ml_score: Mapped[float] = mapped_column(DOUBLE_PRECISION, nullable=True)
    ml_model_version: Mapped[str] = mapped_column(String(64), nullable=True)
    virustotal_enabled: Mapped[bool] = mapped_column(nullable=False, default=False)
    virustotal_result: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    overall_risk: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )

    file_event: Mapped["FileEvent"] = relationship("FileEvent", back_populates="analysis_results", lazy="select")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<AnalysisResult(id={self.id}, overall_risk={self.overall_risk!r})>"


Index("analysis_results_file_event_id_idx", AnalysisResult.file_event_id, unique=True)
Index("analysis_results_overall_risk_idx", AnalysisResult.overall_risk)
Index("analysis_results_sha256_idx", AnalysisResult.sha256)
