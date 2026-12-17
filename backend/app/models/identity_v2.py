"""Normalized append-only v2 Identity, Security, Notification-Prefs, and Config models."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.time import utcnow
from app.models.base import Base, PortableJSON


class UserHub(Base):
    """Immutable identity anchor. Never updated or deleted."""

    __tablename__ = "users_hub"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserIdentityVersion(Base):
    """Append-only versions of profile & contact attributes (3NF, INSERT-only)."""

    __tablename__ = "user_identity_versions"
    __table_args__ = (
        UniqueConstraint("user_id", "version_seq", name="uq_user_identity_version"),
        Index("ix_user_identity_versions_lookup", "user_id", "version_seq"),
        Index("ix_user_identity_versions_email", "email"),
        Index("ix_user_identity_versions_username", "username"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    username: Mapped[str | None] = mapped_column(String(32), nullable=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False, default="User")
    avatar: Mapped[str] = mapped_column(String(32), nullable=False, default="slate")
    is_tombstone: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserCredentialVersion(Base):
    """Append-only credential versions (no password overwrites in place)."""

    __tablename__ = "user_credential_versions"
    __table_args__ = (
        UniqueConstraint("user_id", "version_seq", name="uq_user_credential_version"),
        Index("ix_user_credential_versions_lookup", "user_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    force_password_reset: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserGovernanceHistory(Base):
    """Append-only account lifecycle & role history (verified, approved, deactivated, role)."""

    __tablename__ = "user_governance_history"
    __table_args__ = (
        UniqueConstraint("user_id", "version_seq", name="uq_user_governance_version"),
        Index("ix_user_governance_history_lookup", "user_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="user")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending_verification", index=True)
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    deactivated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserNotificationRule(Base):
    """1NF normalized notification preference facts (replaces notification_prefs_json, INSERT-only)."""

    __tablename__ = "user_notification_rules"
    __table_args__ = (
        UniqueConstraint("user_id", "rule_key", "version_seq", name="uq_user_notif_rule_version"),
        Index("ix_user_notification_rules_lookup", "user_id", "rule_key", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    rule_key: Mapped[str] = mapped_column(String(64), nullable=False)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserLoginEvent(Base):
    """Immutable append-only login telemetry event (avoids mutating user governance state)."""

    __tablename__ = "user_login_events"
    __table_args__ = (Index("ix_user_login_events_user_time", "user_id", "recorded_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class GitHubConnectionVersion(Base):
    """Append-only OAuth token / reauth / revocation history per user."""

    __tablename__ = "github_connection_versions"
    __table_args__ = (
        UniqueConstraint("user_id", "version_seq", name="uq_github_conn_user_version"),
        Index("ix_github_conn_versions_lookup", "user_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    github_user_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    github_login: Mapped[str] = mapped_column(String(128), nullable=False)
    avatar_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    refresh_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scopes: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    needs_reauth: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuthSession(Base):
    """Mutable operational cache for active session cookies & heartbeat updates."""

    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), index=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class OneTimeToken(Base):
    """Mutable operational cache for short-lived email verify & password reset tokens."""

    __tablename__ = "one_time_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), index=True, nullable=False)
    token_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditEvent(Base):
    """Append-only application security & audit feed."""

    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True, index=True)
    target_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(96), index=True, nullable=False)
    before_state: Mapped[str | None] = mapped_column(Text, nullable=True)
    after_state: Mapped[str | None] = mapped_column(Text, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    context_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class HttpRequestEvent(Base):
    """Operational telemetry table for HTTP request monitoring & IPS signals."""

    __tablename__ = "http_request_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    method: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    path: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True, index=True)
    classification: Mapped[str] = mapped_column(String(32), default="clean", index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="info", index=True, nullable=False)
    signals: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class EmailDelivery(Base):
    """Immutable outbound email initiation record."""

    __tablename__ = "email_deliveries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True, index=True)
    recipient_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    template: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class EmailDeliveryStatusEvent(Base):
    """Append-only email delivery status log (queued -> sent / failed)."""

    __tablename__ = "email_delivery_status_events"
    __table_args__ = (
        UniqueConstraint("delivery_id", "version_seq", name="uq_email_delivery_status_ver"),
        Index("ix_email_delivery_status_lookup", "delivery_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    delivery_id: Mapped[str] = mapped_column(ForeignKey("email_deliveries.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    delivery_status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    provider_message_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class BlockedIpEvent(Base):
    """Append-only Active IPS quarantine / unblock ledger (zero DELETE/UPDATE)."""

    __tablename__ = "blocked_ip_events"
    __table_args__ = (
        UniqueConstraint("ip_address", "version_seq", name="uq_blocked_ip_version"),
        Index("ix_blocked_ip_events_lookup", "ip_address", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    action: Mapped[str] = mapped_column(String(24), nullable=False, default="quarantined")  # quarantined | unblocked
    reason: Mapped[str] = mapped_column(String(512), nullable=False, default="Automated IPS quarantine")
    attack_category: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown", index=True)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, default="auto_ips")
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class SystemSettingVersion(Base):
    """Append-only system configuration ledger."""

    __tablename__ = "system_setting_versions"
    __table_args__ = (
        UniqueConstraint("setting_key", "version_seq", name="uq_system_setting_version"),
        Index("ix_system_setting_versions_lookup", "setting_key", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    setting_key: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    setting_value: Mapped[str] = mapped_column(Text, nullable=False, default="")
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    extra_meta: Mapped[dict | None] = mapped_column(PortableJSON, nullable=True)
