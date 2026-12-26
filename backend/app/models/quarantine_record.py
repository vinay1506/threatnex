"""THREATNEX — quarantine_records table model.

Safe quarantine of flagged files.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class QuarantineRecord(Base):
    __tablename__ = "quarantine_records"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    file_event_id: Mapped[int] = mapped_column(
        ForeignKey("file_events.id", name="quarantine_records_file_event_id_fk"),
        nullable=False,
        index=True,
    )
    agent_id: Mapped[int] = mapped_column(
        ForeignKey("endpoint_agents.id", name="quarantine_records_agent_id_fk"),
        nullable=False,
        index=True,
    )
    original_path: Mapped[str] = mapped_column(Text, nullable=False)
    quarantine_path: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )
    restored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="quarantined", index=True
    )

    file_event: Mapped["FileEvent"] = relationship("FileEvent", back_populates="quarantine_records", lazy="select")
    agent: Mapped["EndpointAgent"] = relationship("EndpointAgent", back_populates="quarantine_records", lazy="select")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<QuarantineRecord(id={self.id}, status={self.status!r})>"


Index("quarantine_records_file_event_id_idx", QuarantineRecord.file_event_id)
Index("quarantine_records_agent_id_idx", QuarantineRecord.agent_id)
Index("quarantine_records_sha256_idx", QuarantineRecord.sha256)
