"""THREATNEX — threat_indicators table model.

Malicious indicators shared across endpoints.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_hash_id: Mapped[int] = mapped_column(
        ForeignKey("file_hashes.sha256", name="threat_indicators_file_hash_id_fk"),
        nullable=False,
        index=True,
    )
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(nullable=False, default=True, index=True)

    file_hash: Mapped["FileHash"] = relationship("FileHash", back_populates="threat_indicators", lazy="select")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<ThreatIndicator(id={self.id}, sha256={self.sha256!r})>"


Index("threat_indicators_sha256_idx", ThreatIndicator.sha256)
Index("threat_indicators_is_active_idx", ThreatIndicator.is_active)
