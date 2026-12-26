"""THREATNEX — audit_logs table model.

Immutable audit trail of significant actions.
"""

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", name="audit_logs_user_id_fk"),
        nullable=True,
        index=True,
    )
    endpoint_id: Mapped[int] = mapped_column(
        ForeignKey("endpoints.id", name="audit_logs_endpoint_id_fk"),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=True)
    entity_id: Mapped[int] = mapped_column(nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False, index=True
    )

    user: Mapped["User"] = relationship("User", back_populates="audit_logs", lazy="select")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<AuditLog(id={self.id}, action={self.action!r})>"


Index("audit_logs_created_at_idx", AuditLog.created_at)
