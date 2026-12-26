"""THREATNEX — aws_accounts table model.

Registered AWS accounts monitored (read-only).
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class AwsAccount(Base):
    __tablename__ = "aws_accounts"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    account_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    account_name: Mapped[str] = mapped_column(String(255), nullable=True)
    region: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=None, nullable=False
    )

    resources: Mapped[list["CloudResource"]] = relationship(
        "CloudResource", back_populates="account", lazy="select"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<AwsAccount(id={self.id}, account_id={self.account_id!r})>"


Index("aws_accounts_account_id_idx", AwsAccount.account_id, unique=True)
