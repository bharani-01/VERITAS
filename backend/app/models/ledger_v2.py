"""Unified SHA-256 hash-chained Entity State History ledger for Admin inspection."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.time import utcnow
from app.models.base import Base, PortableJSON


class EntityStateHistory(Base):
    """
    Append-only, hash-chained ledger tracking state/attribute changes across
    all immutable business and governance entities (users, projects, members,
    scans, findings, suppressions, IPS blocks, settings, notifications).
    """

    __tablename__ = "entity_state_history"
    __table_args__ = (
        Index("ix_entity_state_history_entity", "entity_type", "entity_id", "version_seq"),
        Index("ix_entity_state_history_recorded", "recorded_at"),
    )

    ledger_seq: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    event_id: Mapped[str] = mapped_column(String(36), unique=True, nullable=False, default=lambda: str(uuid4()))
    entity_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    prev_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    next_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    changed_fields_json: Mapped[dict | None] = mapped_column(PortableJSON, nullable=True)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True, index=True)
    actor_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
