"""THREATNEX — response_actions table model.

Actions taken in response to incidents/events.
"""

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    security_incident_id: Mapped[int] = mapped_column(
        ForeignKey("security_incidents.id", name="response_actions_security_incident_id_fk"),
        nullable=False,
        index=True,
    )
    file_event_id: Mapped[int] = mapped_column(
        ForeignKey("file_events.id", name="response_actions_file_event_id_fk"),
        nullable=True,
        index=True,
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    action_by: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False, index=True
    )

    incident: Mapped["SecurityIncident"] = relationship("SecurityIncident", back_populates="response_actions", lazy="select")
    file_event: Mapped["FileEvent"] = relationship("FileEvent", back_populates="response_actions", lazy="select")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<ResponseAction(id={self.id}, action_type={self.action_type!r})>"


Index("response_actions_security_incident_id_idx", ResponseAction.security_incident_id)
Index("response_actions_file_event_id_idx", ResponseAction.file_event_id)
