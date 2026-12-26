"""THREATNEX — endpoints table model.

Monitored endpoint devices.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", name="endpoints_user_id_fk"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    os: Mapped[str] = mapped_column(String(64), nullable=False)
    os_version: Mapped[str] = mapped_column(String(128), nullable=True)
    agent_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="offline")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )

    owner: Mapped["User"] = relationship("User", back_populates="endpoints", lazy="select")
    agents: Mapped[list["EndpointAgent"]] = relationship(
        "EndpointAgent", back_populates="endpoint", lazy="select"
    )
    file_events: Mapped[list["FileEvent"]] = relationship(
        "FileEvent", back_populates="endpoint", lazy="select"
    )
    incidents: Mapped[list["SecurityIncident"]] = relationship(
        "SecurityIncident", back_populates="endpoint", lazy="select"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Endpoint(id={self.id}, hostname={self.hostname!r})>"


Index("endpoints_user_id_idx", Endpoint.user_id)
Index("endpoints_agent_id_idx", Endpoint.agent_id, unique=True)
Index("endpoints_status_idx", Endpoint.status)
