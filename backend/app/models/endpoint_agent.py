"""THREATNEX — endpoint_agents table model.

Agent installation records (distinct from the endpoint device).
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class EndpointAgent(Base):
    __tablename__ = "endpoint_agents"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    endpoint_id: Mapped[int] = mapped_column(
        ForeignKey("endpoints.id", name="endpoint_agents_endpoint_id_fk"),
        nullable=False,
        index=True,
    )
    agent_token: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    version: Mapped[str] = mapped_column(String(64), nullable=True)
    installed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="agents", lazy="select")
    file_events: Mapped[list["FileEvent"]] = relationship(
        "FileEvent", back_populates="agent", lazy="select"
    )
    quarantine_records: Mapped[list["QuarantineRecord"]] = relationship(
        "QuarantineRecord", back_populates="agent", lazy="select"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<EndpointAgent(id={self.id}, agent_token={self.agent_token!r})>"


Index("endpoint_agents_endpoint_id_idx", EndpointAgent.endpoint_id)
