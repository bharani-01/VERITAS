"""Append-only Identity, GitHub Connection, Active IPS & System Setting ledger repository."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.time import ensure_utc, utcnow
from app.models.identity_v2 import (
    BlockedIpEvent,
    EmailDelivery,
    EmailDeliveryStatusEvent,
    GitHubConnectionVersion,
    SystemSettingVersion,
    UserCredentialVersion,
    UserGovernanceHistory,
    UserHub,
    UserIdentityVersion,
    UserLoginEvent,
    UserNotificationRule,
)
from app.services.state_history import append_state_history
from app.services.store_common import (
    BlockedIpView,
    GitHubConnView,
    SystemSettingView,
    UserView,
    next_version,
)

DEFAULT_NOTIFICATION_PREFS: dict[str, bool] = {
    "notify_on_scan_started": False,
    "notify_on_scan_completed": True,
    "notify_on_scan_failed": True,
    "notify_on_critical_findings": True,
    "receive_admin_updates": True,
    "receive_admin_promotions": True,
    "receive_admin_alerts": True,
}


def get_user_notification_prefs(db: Session, user_id: str) -> dict[str, bool]:
    rows = list(
        db.scalars(
            select(UserNotificationRule)
            .where(UserNotificationRule.user_id == user_id)
            .order_by(UserNotificationRule.rule_key.asc(), UserNotificationRule.version_seq.desc())
        ).all()
    )
    prefs = dict(DEFAULT_NOTIFICATION_PREFS)
    seen: set[str] = set()
    for r in rows:
        if r.rule_key in seen:
            continue
        seen.add(r.rule_key)
        if r.rule_key in prefs:
            prefs[r.rule_key] = bool(r.enabled)
    return prefs


def _row_to_user_view(db: Session, row: Any) -> UserView:
    prefs = get_user_notification_prefs(db, row["id"])
    return UserView(
        id=row["id"],
        display_name=row["display_name"],
        username=row["username"],
        avatar=row["avatar"],
        email=row["email"],
        password_hash=row["password_hash"],
        force_password_reset=bool(row["force_password_reset"]),
        role=row["role"],
        status=row["status"],
        email_verified_at=ensure_utc(row["email_verified_at"]) if row["email_verified_at"] else None,
        approved_at=ensure_utc(row["approved_at"]) if row["approved_at"] else None,
        approved_by_user_id=row["approved_by_user_id"],
        deactivated_at=ensure_utc(row["deactivated_at"]) if row["deactivated_at"] else None,
        last_login_at=ensure_utc(row["last_login_at"]) if row["last_login_at"] else None,
        created_at=ensure_utc(row["created_at"]) or utcnow(),
        updated_at=ensure_utc(row["updated_at"]) or utcnow(),
        notification_prefs=prefs,
    )


def get_user_by_id(db: Session, user_id: str) -> UserView | None:
    row = db.execute(
        text("SELECT * FROM v_users_current WHERE id = :uid"),
        {"uid": user_id},
    ).mappings().first()
    return _row_to_user_view(db, row) if row else None


def get_user_by_email(db: Session, email: str) -> UserView | None:
    row = db.execute(
        text("SELECT * FROM v_users_current WHERE LOWER(email) = :em"),
        {"em": (email or "").strip().lower()},
    ).mappings().first()
    return _row_to_user_view(db, row) if row else None


def get_user_by_username(db: Session, username: str) -> UserView | None:
    clean = (username or "").strip().lstrip("@").lower()
    if not clean:
        return None
    row = db.execute(
        text("SELECT * FROM v_users_current WHERE LOWER(username) = :un"),
        {"un": clean},
    ).mappings().first()
    return _row_to_user_view(db, row) if row else None


def list_users(
    db: Session,
    *,
    role: str | None = None,
    status: str | None = None,
    query: str | None = None,
) -> list[UserView]:
    sql = "SELECT * FROM v_users_current WHERE 1=1"
    params: dict[str, Any] = {}
    if role:
        sql += " AND role = :role"
        params["role"] = role.strip().lower()
    if status:
        sql += " AND status = :status"
        params["status"] = status.strip().lower()
    if query:
        sql += " AND (LOWER(email) LIKE :q OR LOWER(display_name) LIKE :q OR LOWER(COALESCE(username, '')) LIKE :q)"
        params["q"] = f"%{query.strip().lower()}%"
    sql += " ORDER BY created_at DESC"
    rows = db.execute(text(sql), params).mappings().all()
    return [_row_to_user_view(db, r) for r in rows]


def create_user(
    db: Session,
    *,
    email: str,
    password_hash: str,
    display_name: str = "User",
    username: str | None = None,
    avatar: str = "slate",
    role: str = "user",
    status: str = "pending_verification",
    email_verified_at: datetime | None = None,
    clear_email_verified_at: bool = False,
    approved_at: datetime | None = None,
    approved_by_user_id: str | None = None,
    force_password_reset: bool = False,
    actor_user_id: str | None = None,
    reason: str | None = "account_created",
    user_id: str | None = None,
    commit: bool = True,
) -> UserView:
    now = utcnow()
    uid = user_id or str(uuid4())
    norm_email = email.strip().lower()
    norm_user = username.strip().lower() if username else None

    db.add(UserHub(id=uid, created_at=now))
    db.flush()
    db.add(
        UserIdentityVersion(
            user_id=uid,
            version_seq=1,
            email=norm_email,
            username=norm_user,
            display_name=(display_name or "User").strip()[:120] or "User",
            avatar=(avatar or "slate").strip()[:32],
            is_tombstone=False,
            actor_user_id=actor_user_id or uid,
            recorded_at=now,
        )
    )
    db.add(
        UserCredentialVersion(
            user_id=uid,
            version_seq=1,
            password_hash=password_hash,
            force_password_reset=bool(force_password_reset),
            actor_user_id=actor_user_id or uid,
            recorded_at=now,
        )
    )
    db.add(
        UserGovernanceHistory(
            user_id=uid,
            version_seq=1,
            role=role,
            status=status,
            email_verified_at=email_verified_at,
            approved_at=approved_at,
            approved_by_user_id=approved_by_user_id,
            reason=reason,
            actor_user_id=actor_user_id or uid,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="user",
        entity_id=uid,
        version_seq=1,
        prev_status=None,
        next_status=status,
        changed_fields={"email": norm_email, "role": role, "username": norm_user},
        reason=reason,
        actor_user_id=actor_user_id or uid,
        actor_role=role,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    created = get_user_by_id(db, uid)
    assert created is not None
    return created


def append_user_identity(
    db: Session,
    user_id: str,
    *,
    display_name: str | None = None,
    username: str | None = None,
    avatar: str | None = None,
    email: str | None = None,
    actor_user_id: str | None = None,
    reason: str | None = "profile_updated",
    commit: bool = True,
) -> UserView:
    cur = get_user_by_id(db, user_id)
    if not cur:
        raise ValueError("User not found")
    seq = next_version(db, UserIdentityVersion.version_seq, UserIdentityVersion.user_id, user_id)
    now = utcnow()
    next_email = (email.strip().lower() if email is not None else cur.email)
    next_user = (username.strip().lower() if username is not None else cur.username)
    next_name = (display_name.strip()[:120] if display_name is not None else cur.display_name)
    next_avatar = (avatar.strip().lower()[:32] if avatar is not None else cur.avatar)

    db.add(
        UserIdentityVersion(
            user_id=user_id,
            version_seq=seq,
            email=next_email,
            username=next_user,
            display_name=next_name,
            avatar=next_avatar,
            is_tombstone=False,
            actor_user_id=actor_user_id or user_id,
            recorded_at=now,
        )
    )
    changed: dict[str, Any] = {}
    if next_name != cur.display_name:
        changed["display_name"] = {"from": cur.display_name, "to": next_name}
    if next_user != cur.username:
        changed["username"] = {"from": cur.username, "to": next_user}
    if next_avatar != cur.avatar:
        changed["avatar"] = {"from": cur.avatar, "to": next_avatar}
    if next_email != cur.email:
        changed["email"] = {"from": cur.email, "to": next_email}
    append_state_history(
        db,
        entity_type="user_profile",
        entity_id=user_id,
        version_seq=seq,
        prev_status=cur.status,
        next_status=cur.status,
        changed_fields=changed or {"profile": "unchanged"},
        reason=reason,
        actor_user_id=actor_user_id or user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_user_by_id(db, user_id)  # type: ignore[return-value]


def append_user_credential(
    db: Session,
    user_id: str,
    *,
    password_hash: str | None = None,
    force_password_reset: bool | None = None,
    actor_user_id: str | None = None,
    reason: str | None = "credential_updated",
    commit: bool = True,
) -> UserView:
    cur = get_user_by_id(db, user_id)
    if not cur:
        raise ValueError("User not found")
    seq = next_version(db, UserCredentialVersion.version_seq, UserCredentialVersion.user_id, user_id)
    now = utcnow()
    next_hash = password_hash if password_hash is not None else cur.password_hash
    next_force = cur.force_password_reset if force_password_reset is None else bool(force_password_reset)
    db.add(
        UserCredentialVersion(
            user_id=user_id,
            version_seq=seq,
            password_hash=next_hash,
            force_password_reset=next_force,
            actor_user_id=actor_user_id or user_id,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="user_credential",
        entity_id=user_id,
        version_seq=seq,
        prev_status=cur.status,
        next_status=cur.status,
        changed_fields={
            "password_rotated": password_hash is not None,
            "force_password_reset": next_force,
        },
        reason=reason,
        actor_user_id=actor_user_id or user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_user_by_id(db, user_id)  # type: ignore[return-value]


def append_user_governance(
    db: Session,
    user_id: str,
    *,
    role: str | None = None,
    status: str | None = None,
    email_verified_at: datetime | None = None,
    clear_email_verified_at: bool = False,
    approved_at: datetime | None = None,
    approved_by_user_id: str | None = None,
    deactivated_at: datetime | None = None,
    clear_deactivated_at: bool = False,
    actor_user_id: str | None = None,
    actor_role: str | None = None,
    reason: str | None = None,
    ip_address: str | None = None,
    commit: bool = True,
) -> UserView:
    cur = get_user_by_id(db, user_id)
    if not cur:
        raise ValueError("User not found")
    seq = next_version(db, UserGovernanceHistory.version_seq, UserGovernanceHistory.user_id, user_id)
    now = utcnow()
    next_role = role if role is not None else cur.role
    next_status = status if status is not None else cur.status
    next_verified = None if clear_email_verified_at else (email_verified_at if email_verified_at is not None else cur.email_verified_at)
    next_approved = approved_at if approved_at is not None else cur.approved_at
    next_approver = approved_by_user_id if approved_by_user_id is not None else cur.approved_by_user_id
    next_deact = None if clear_deactivated_at else (deactivated_at if deactivated_at is not None else cur.deactivated_at)

    db.add(
        UserGovernanceHistory(
            user_id=user_id,
            version_seq=seq,
            role=next_role,
            status=next_status,
            email_verified_at=next_verified,
            approved_at=next_approved,
            approved_by_user_id=next_approver,
            deactivated_at=next_deact,
            reason=reason,
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="user",
        entity_id=user_id,
        version_seq=seq,
        prev_status=cur.status,
        next_status=next_status,
        changed_fields={"role": {"from": cur.role, "to": next_role}},
        reason=reason,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        ip_address=ip_address,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_user_by_id(db, user_id)  # type: ignore[return-value]


def append_user_login(
    db: Session,
    user_id: str,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
    commit: bool = True,
) -> None:
    db.add(
        UserLoginEvent(
            user_id=user_id,
            ip_address=ip_address[:64] if ip_address else None,
            user_agent=user_agent[:512] if user_agent else None,
            recorded_at=utcnow(),
        )
    )
    if commit:
        db.commit()
    else:
        db.flush()


def update_user_notification_rules(
    db: Session,
    user_id: str,
    updates: dict[str, bool | None],
    *,
    actor_user_id: str | None = None,
    commit: bool = True,
) -> dict[str, bool]:
    current = get_user_notification_prefs(db, user_id)
    now = utcnow()
    changed: dict[str, Any] = {}
    for key, val in updates.items():
        if key not in DEFAULT_NOTIFICATION_PREFS or val is None:
            continue
        bval = bool(val)
        if current.get(key) == bval:
            continue
        seq = (
            db.scalar(
                select(func.max(UserNotificationRule.version_seq)).where(
                    UserNotificationRule.user_id == user_id,
                    UserNotificationRule.rule_key == key,
                )
            )
            or 0
        ) + 1
        db.add(
            UserNotificationRule(
                user_id=user_id,
                rule_key=key,
                version_seq=int(seq),
                enabled=bval,
                actor_user_id=actor_user_id or user_id,
                recorded_at=now,
            )
        )
        changed[key] = {"from": current.get(key), "to": bval}
        current[key] = bval
    if changed:
        append_state_history(
            db,
            entity_type="user_notification_prefs",
            entity_id=user_id,
            version_seq=1,
            prev_status="configured",
            next_status="configured",
            changed_fields=changed,
            reason="notification_preferences_updated",
            actor_user_id=actor_user_id or user_id,
            valid_from=now,
        )
    if commit:
        db.commit()
    else:
        db.flush()
    return current


# ============================================================================
# GitHub Connection Append-Only Ledger
# ============================================================================


def _gh_row_to_view(r: Any) -> GitHubConnView:
    return GitHubConnView(
        id=r["id"],
        user_id=r["user_id"],
        github_user_id=r["github_user_id"],
        github_login=r["github_login"],
        avatar_url=r["avatar_url"],
        token_encrypted=r["token_encrypted"],
        refresh_token_encrypted=r["refresh_token_encrypted"],
        token_expires_at=ensure_utc(r["token_expires_at"]) if r["token_expires_at"] else None,
        scopes=r["scopes"],
        needs_reauth=bool(r["needs_reauth"]),
        connected_at=ensure_utc(r["recorded_at"]) or utcnow(),
        revoked_at=ensure_utc(r["revoked_at"]) if r["revoked_at"] else None,
    )


def get_active_github_connection(db: Session, user_id: str) -> GitHubConnView | None:
    row = db.execute(
        text("SELECT * FROM v_github_connections_current WHERE user_id = :uid"),
        {"uid": user_id},
    ).mappings().first()
    return _gh_row_to_view(row) if row else None


def upsert_github_connection(
    db: Session,
    user_id: str,
    *,
    github_user_id: int,
    github_login: str,
    avatar_url: str | None = None,
    token_encrypted: str,
    refresh_token_encrypted: str | None = None,
    token_expires_at: datetime | None = None,
    scopes: str = "",
    needs_reauth: bool = False,
    is_revoked: bool = False,
    reason: str = "github_connected",
    commit: bool = True,
) -> GitHubConnView | None:
    cur = get_active_github_connection(db, user_id)
    seq = next_version(db, GitHubConnectionVersion.version_seq, GitHubConnectionVersion.user_id, user_id)
    now = utcnow()
    row = GitHubConnectionVersion(
        user_id=user_id,
        version_seq=seq,
        github_user_id=int(github_user_id),
        github_login=github_login,
        avatar_url=avatar_url,
        token_encrypted=token_encrypted,
        refresh_token_encrypted=refresh_token_encrypted,
        token_expires_at=token_expires_at,
        scopes=scopes,
        needs_reauth=bool(needs_reauth),
        is_revoked=bool(is_revoked),
        revoked_at=now if is_revoked else None,
        actor_user_id=user_id,
        recorded_at=now,
    )
    db.add(row)
    append_state_history(
        db,
        entity_type="github_connection",
        entity_id=user_id,
        version_seq=seq,
        prev_status="revoked" if not cur else ("needs_reauth" if cur.needs_reauth else "connected"),
        next_status="revoked" if is_revoked else ("needs_reauth" if needs_reauth else "connected"),
        changed_fields={"github_login": github_login, "needs_reauth": bool(needs_reauth)},
        reason=reason,
        actor_user_id=user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return None if is_revoked else get_active_github_connection(db, user_id)


def mark_github_connection_flags(
    db: Session,
    user_id: str,
    *,
    token_encrypted: str | None = None,
    refresh_token_encrypted: str | None = None,
    token_expires_at: datetime | None = None,
    needs_reauth: bool | None = None,
    is_revoked: bool = False,
    reason: str = "github_state_updated",
    commit: bool = True,
) -> GitHubConnView | None:
    cur = get_active_github_connection(db, user_id)
    if not cur:
        return None
    return upsert_github_connection(
        db,
        user_id,
        github_user_id=cur.github_user_id,
        github_login=cur.github_login,
        avatar_url=cur.avatar_url,
        token_encrypted=token_encrypted if token_encrypted is not None else cur.token_encrypted,
        refresh_token_encrypted=(
            refresh_token_encrypted if refresh_token_encrypted is not None else cur.refresh_token_encrypted
        ),
        token_expires_at=token_expires_at if token_expires_at is not None else cur.token_expires_at,
        scopes=cur.scopes,
        needs_reauth=cur.needs_reauth if needs_reauth is None else bool(needs_reauth),
        is_revoked=is_revoked,
        reason=reason,
        commit=commit,
    )


# ============================================================================
# Blocked IPs, Email Statuses & System Settings (Append-Only)
# ============================================================================


def append_blocked_ip(
    db: Session,
    *,
    ip_address: str,
    action: str,
    reason: str,
    attack_category: str = "manual",
    hit_count: int = 1,
    expires_at: datetime | None = None,
    actor: str = "auto_ips",
    actor_user_id: str | None = None,
    commit: bool = True,
) -> BlockedIpView:
    clean_ip = ip_address.strip()[:64]
    seq = (
        db.scalar(
            select(func.max(BlockedIpEvent.version_seq)).where(BlockedIpEvent.ip_address == clean_ip)
        )
        or 0
    ) + 1
    prev = db.scalar(
        select(BlockedIpEvent.action)
        .where(BlockedIpEvent.ip_address == clean_ip)
        .order_by(BlockedIpEvent.version_seq.desc())
        .limit(1)
    )
    now = utcnow()
    row = BlockedIpEvent(
        ip_address=clean_ip,
        version_seq=int(seq),
        action=action,
        reason=reason[:512],
        attack_category=attack_category[:64],
        hit_count=hit_count,
        expires_at=expires_at,
        actor=actor[:128],
        recorded_at=now,
    )
    db.add(row)
    append_state_history(
        db,
        entity_type="blocked_ip",
        entity_id=clean_ip,
        version_seq=int(seq),
        prev_status=prev,
        next_status=action,
        changed_fields={"attack_category": attack_category, "hit_count": hit_count},
        reason=reason,
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return BlockedIpView(
        ip_address=clean_ip,
        reason=row.reason,
        attack_category=row.attack_category,
        hit_count=row.hit_count,
        blocked_at=ensure_utc(row.recorded_at) or now,
        expires_at=ensure_utc(row.expires_at) if row.expires_at else None,
        created_by=row.actor,
        version_seq=row.version_seq,
    )


def list_active_blocked_ips(db: Session, *, include_expired: bool = True) -> list[BlockedIpView]:
    rows = db.execute(
        text("SELECT * FROM v_blocked_ips_current ORDER BY blocked_at DESC")
    ).mappings().all()
    now = utcnow()
    out: list[BlockedIpView] = []
    for r in rows:
        exp = ensure_utc(r["expires_at"]) if r["expires_at"] else None
        if not include_expired and exp is not None and exp <= now:
            continue
        out.append(
            BlockedIpView(
                ip_address=r["ip_address"],
                reason=r["reason"],
                attack_category=r["attack_category"],
                hit_count=int(r["hit_count"]),
                blocked_at=ensure_utc(r["blocked_at"]) or now,
                expires_at=exp,
                created_by=r["created_by"],
                version_seq=int(r["version_seq"]),
            )
        )
    return out


def get_system_setting(db: Session, key: str) -> SystemSettingView | None:
    row = db.execute(
        text("SELECT * FROM v_system_settings_current WHERE key = :k"),
        {"k": key},
    ).mappings().first()
    if not row:
        return None
    return SystemSettingView(
        key=row["key"],
        value=row["value"],
        updated_by_user_id=row["updated_by_user_id"],
        updated_at=ensure_utc(row["updated_at"]) or utcnow(),
    )


def set_system_setting(
    db: Session,
    *,
    key: str,
    value: str,
    actor_user_id: str | None = None,
    reason: str | None = None,
    commit: bool = True,
) -> SystemSettingView:
    cur = get_system_setting(db, key)
    seq = (
        db.scalar(
            select(func.max(SystemSettingVersion.version_seq)).where(SystemSettingVersion.setting_key == key)
        )
        or 0
    ) + 1
    now = utcnow()
    db.add(
        SystemSettingVersion(
            setting_key=key[:96],
            version_seq=int(seq),
            setting_value=value,
            reason=reason,
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="system_setting",
        entity_id=key,
        version_seq=int(seq),
        prev_status=cur.value if cur else None,
        next_status=value[:64],
        changed_fields={"key": key, "value": value},
        reason=reason,
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return SystemSettingView(
        key=key,
        value=value,
        updated_by_user_id=actor_user_id,
        updated_at=now,
    )


def create_email_delivery(
    db: Session,
    *,
    user_id: str | None,
    recipient_email: str | None,
    template: str,
    initial_status: str = "queued",
) -> EmailDelivery:
    now = utcnow()
    row = EmailDelivery(
        user_id=user_id,
        recipient_email=recipient_email[:320] if recipient_email else None,
        template=template[:64],
        created_at=now,
    )
    db.add(row)
    db.flush()
    db.add(
        EmailDeliveryStatusEvent(
            delivery_id=row.id,
            version_seq=1,
            delivery_status=initial_status,
            recorded_at=now,
        )
    )
    db.flush()
    return row


def append_email_delivery_status(
    db: Session,
    delivery_id: str,
    *,
    delivery_status: str,
    provider_message_id: str | None = None,
) -> None:
    seq = next_version(db, EmailDeliveryStatusEvent.version_seq, EmailDeliveryStatusEvent.delivery_id, delivery_id)
    db.add(
        EmailDeliveryStatusEvent(
            delivery_id=delivery_id,
            version_seq=seq,
            delivery_status=delivery_status,
            provider_message_id=provider_message_id,
            recorded_at=utcnow(),
        )
    )
    db.flush()
