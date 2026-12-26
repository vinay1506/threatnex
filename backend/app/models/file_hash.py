"""THREATNEX — file_hashes table model.

Hash store for reputation lookup (one row per distinct SHA-256).
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class FileHash(Base):
    __tablename__ = "file_hashes"

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    total_seen: Mapped[int] = mapped_column(nullable=False, default=1)
    reputation: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown", index=True
    )
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="local")

    file_event: Mapped["FileEvent"] = relationship(
        "FileEvent",
        primaryjoin="foreign(FileHash.sha256) == remote(FileEvent.sha256)",
        lazy="select"
    )
    threat_indicators: Mapped[list["ThreatIndicator"]] = relationship(
        "ThreatIndicator", back_populates="file_hash", lazy="select"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<FileHash(sha256={self.sha256!r}, reputation={self.reputation!r})>"


Index("file_hashes_reputation_idx", FileHash.reputation)
