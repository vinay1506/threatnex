"""THREATNEX — cloud_resources table model.

Discovered AWS resources.
"""

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class CloudResource(Base):
    __tablename__ = "cloud_resources"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    aws_account_id: Mapped[int] = mapped_column(
        ForeignKey("aws_accounts.id", name="cloud_resources_aws_account_id_fk"),
        nullable=False,
        index=True,
    )
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    region: Mapped[str] = mapped_column(String(64), nullable=True)
    config_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    last_inspected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )

    account: Mapped["AwsAccount"] = relationship("AwsAccount", back_populates="resources", lazy="select")
    findings: Mapped[list["CloudSecurityFinding"]] = relationship(
        "CloudSecurityFinding", back_populates="resource", lazy="select"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<CloudResource(id={self.id}, resource_type={self.resource_type!r})>"


Index("cloud_resources_aws_account_id_idx", CloudResource.aws_account_id)
Index("cloud_resources_resource_type_idx", CloudResource.resource_type)
Index("cloud_resources_resource_id_idx", CloudResource.resource_id)
