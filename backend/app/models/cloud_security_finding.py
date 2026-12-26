"""THREATNEX — cloud_security_findings table model.

Findings from cloud inspection.
"""

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import DateTime, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class CloudSecurityFinding(Base):
    __tablename__ = "cloud_security_findings"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    cloud_resource_id: Mapped[int] = mapped_column(
        ForeignKey("cloud_resources.id", name="cloud_security_findings_cloud_resource_id_fk"),
        nullable=False,
        index=True,
    )
    finding_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False, index=True
    )
    resolved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    resource: Mapped["CloudResource"] = relationship("CloudResource", back_populates="findings", lazy="select")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<CloudSecurityFinding(id={self.id}, severity={self.severity!r})>"


Index("cloud_security_findings_cloud_resource_id_idx", CloudSecurityFinding.cloud_resource_id)
Index("cloud_security_findings_severity_idx", CloudSecurityFinding.severity)
Index("cloud_security_findings_status_idx", CloudSecurityFinding.status)
Index("cloud_security_findings_created_at_idx", CloudSecurityFinding.created_at)
