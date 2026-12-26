"""THREATNEX — cloudtrail_events table model.

Selected CloudTrail security events (raw, sanitized).
"""

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class CloudTrailEvent(Base):
    __tablename__ = "cloudtrail_events"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    aws_account_id: Mapped[int] = mapped_column(
        ForeignKey("aws_accounts.id", name="cloudtrail_events_aws_account_id_fk"),
        nullable=False,
        index=True,
    )
    event_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    event_name: Mapped[str] = mapped_column(String(128), nullable=False)
    event_source: Mapped[str] = mapped_column(String(128), nullable=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    user_identity: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=True)
    resources: Mapped[list[Any]] = mapped_column(JSONB, nullable=True)
    raw_event: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    processed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )

    account: Mapped["AwsAccount"] = relationship("AwsAccount", lazy="select")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<CloudTrailEvent(id={self.id}, event_id={self.event_id!r})>"


Index("cloudtrail_events_aws_account_id_idx", CloudTrailEvent.aws_account_id)
Index("cloudtrail_events_event_id_idx", CloudTrailEvent.event_id, unique=True)
Index("cloudtrail_events_event_time_idx", CloudTrailEvent.event_time)
Index("cloudtrail_events_processed_idx", CloudTrailEvent.processed)
