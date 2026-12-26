"""THREATNEX — security_incidents table model.

Unified endpoint + cloud incidents.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    endpoint_id: Mapped[int] = mapped_column(
        ForeignKey("endpoints.id", name="security_incidents_endpoint_id_fk"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False, index=True
    )
    resolved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="incidents", lazy="select")
    response_actions: Mapped[list["ResponseAction"]] = relationship(
        "ResponseAction", back_populates="incident", lazy="select"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<SecurityIncident(id={self.id}, incident_id={self.incident_id!r})>"


Index("security_incidents_incident_id_idx", SecurityIncident.incident_id, unique=True)
Index("security_incidents_severity_idx", SecurityIncident.severity)
Index("security_incidents_status_idx", SecurityIncident.status)
Index("security_incidents_created_at_idx", SecurityIncident.created_at)
