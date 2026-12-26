"""THREATNEX — file_events table model.

Every file detection reported by an agent.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import BIGINT, Boolean, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class FileEvent(Base):
    __tablename__ = "file_events"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    endpoint_id: Mapped[int] = mapped_column(
        ForeignKey("endpoints.id", name="file_events_endpoint_id_fk"),
        nullable=False,
        index=True,
    )
    agent_id: Mapped[int] = mapped_column(
        ForeignKey("endpoint_agents.id", name="file_events_agent_id_fk"),
        nullable=False,
        index=True,
    )
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    file_name: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size: Mapped[int] = mapped_column(BIGINT, nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=True)
    file_type: Mapped[str] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending", index=True
    )

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="file_events", lazy="select")
    agent: Mapped["EndpointAgent"] = relationship(
        "EndpointAgent", back_populates="file_events", lazy="select"
    )
    file_hash: Mapped["FileHash"] = relationship(
        "FileHash",
        primaryjoin="foreign(FileEvent.sha256) == remote(FileHash.sha256)",
        lazy="select", uselist=False
    )
    analysis_results: Mapped[list["AnalysisResult"]] = relationship(
        "AnalysisResult", back_populates="file_event", lazy="select"
    )
    quarantine_records: Mapped[list["QuarantineRecord"]] = relationship(
        "QuarantineRecord", back_populates="file_event", lazy="select"
    )
    response_actions: Mapped[list["ResponseAction"]] = relationship(
        "ResponseAction", back_populates="file_event", lazy="select"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<FileEvent(id={self.id}, event_id={self.event_id!r})>"


Index("file_events_endpoint_id_idx", FileEvent.endpoint_id)
Index("file_events_sha256_idx", FileEvent.sha256)
Index("file_events_created_at_idx", FileEvent.created_at)
Index("file_events_status_idx", FileEvent.status)
Index("file_events_event_id_idx", FileEvent.event_id, unique=True)
