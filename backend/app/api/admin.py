from __future__ import annotations

import json
import logging
from collections import defaultdict
from datetime import datetime, timedelta

from fastapi import APIRouter, Body, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, column, func, or_, select, table, text, update
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.database import db_session
from app.core.security import normalize_email, token_hash
from app.core.time import ensure_utc, is_expired, utcnow
from app.models import AuditEvent, AuthSession, HttpRequestEvent
from app.schemas import UserPatch
from app.services.audit import audit, audit_broadcaster, audit_severity, public_user, serialize_audit_event, snapshot
from app.services.auth import active_admin_count
from app.services.email import send_account_status, send_token_email
from app.services.host_fs import list_dir, list_mounts, normalize_root, resolve_download
from app.services.http_classifier import ATTACK_FAMILIES
from app.services.http_traffic import (
    block_ip_address,
    list_blocked_ips,
    serialize_http_event,
    unblock_ip_address,
)
from app.services.security_ai import analyze_http_security
from app.services.state_history import (
    iter_state_history_csv,
    query_state_history,
    verify_state_history_chain,
)
from app.services.store_common import UserView
from app.services.store_identity import (
    append_user_credential,
    append_user_governance,
    append_user_identity,
    get_active_github_connection,
    get_system_setting,
    get_user_by_email,
    get_user_by_id,
    list_active_blocked_ips,
    list_users as list_users_v2,
    mark_github_connection_flags,
    set_system_setting,
)
from app.services.store_projects import list_projects as list_projects_v2

router = APIRouter(prefix="/admin", tags=["admin"])


def _parse_ts(val: datetime | str | None) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return ensure_utc(val)
    try:
        return ensure_utc(datetime.fromisoformat(str(val).replace("Z", "+00:00")))
    except ValueError:
        return None


def _minute_key(dt: datetime) -> str:
    """Stable UTC minute bucket key (avoids naive vs aware isoformat mismatches)."""
    u = ensure_utc(dt).replace(second=0, microsecond=0)
    return u.strftime("%Y-%m-%dT%H:%M:00Z")


@router.get("/dashboard")
def admin_dashboard(_: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    """Identity, workspace, and security analytics overview."""
    now = utcnow()
    status_rows = db.execute(
        text("SELECT status, COUNT(*) FROM v_users_current GROUP BY status")
    ).all()
    by_status = {status: int(count) for status, count in status_rows}
    total = sum(by_status.values())
    pending_approval = list_users_v2(db, status="pending_approval")[:8]
    recent_events = list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.action != "api_request")
            .order_by(AuditEvent.created_at.desc())
            .limit(10)
        )
    )

    # 7-day activity buckets (UTC date)
    start_day = (now - timedelta(days=6)).replace(hour=0, minute=0, second=0, microsecond=0)
    day_keys = [(start_day + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(7)]
    scans_by_day = {d: 0 for d in day_keys}
    signups_by_day = {d: 0 for d in day_keys}
    events_by_day = {d: 0 for d in day_keys}

    for raw_dt in db.execute(
        text("SELECT created_at FROM v_scans_current WHERE created_at >= :start"),
        {"start": start_day},
    ).scalars().all():
        dt = _parse_ts(raw_dt)
        if dt:
            k = dt.strftime("%Y-%m-%d")
            if k in scans_by_day:
                scans_by_day[k] += 1

    for raw_dt in db.execute(
        text("SELECT created_at FROM v_users_current WHERE created_at >= :start"),
        {"start": start_day},
    ).scalars().all():
        dt = _parse_ts(raw_dt)
        if dt:
            k = dt.strftime("%Y-%m-%d")
            if k in signups_by_day:
                signups_by_day[k] += 1

    for dt in db.scalars(
        select(AuditEvent.created_at).where(AuditEvent.created_at >= start_day, AuditEvent.action != "api_request")
    ).all():
        if dt:
            k = ensure_utc(dt).strftime("%Y-%m-%d")
            if k in events_by_day:
                events_by_day[k] += 1

    sev_rows = db.execute(
        text("SELECT severity, COUNT(*) FROM v_findings_current GROUP BY severity")
    ).all()
    by_sev = {(s or "info").lower(): int(c) for s, c in sev_rows}

    scan_rows = db.execute(
        text("SELECT status, COUNT(*) FROM v_scans_current GROUP BY status")
    ).all()
    by_scan_status = {(s or "unknown").lower(): int(c) for s, c in scan_rows}

    active_sessions = (
        db.scalar(
            select(func.count())
            .select_from(AuthSession)
            .where(AuthSession.revoked_at.is_(None), AuthSession.expires_at > now)
        )
        or 0
    )
    blocked_ips = len(list_active_blocked_ips(db, include_expired=False))
    admins_count = int(
        db.execute(text("SELECT COUNT(*) FROM v_users_current WHERE role = 'admin'")).scalar() or 0
    )
    projects_count = int(db.execute(text("SELECT COUNT(*) FROM v_projects_current")).scalar() or 0)
    scans_count = int(db.execute(text("SELECT COUNT(*) FROM v_scans_current")).scalar() or 0)
    findings_count = int(db.execute(text("SELECT COUNT(*) FROM v_findings_current")).scalar() or 0)
    gh_count = int(db.execute(text("SELECT COUNT(*) FROM v_github_connections_current")).scalar() or 0)

    return {
        "totals": {
            "users": total,
            "active": by_status.get("active", 0),
            "pending_approval": by_status.get("pending_approval", 0),
            "pending_verification": by_status.get("pending_verification", 0),
            "deactivated": by_status.get("deactivated", 0),
            "suspended": by_status.get("suspended", 0),
            "rejected": by_status.get("rejected", 0),
            "admins": admins_count,
            "projects": projects_count,
            "scans": scans_count,
            "findings": findings_count,
            "active_sessions": int(active_sessions),
            "blocked_ips": int(blocked_ips),
            "github_connections": gh_count,
        },
        "analytics": {
            "activity_7d": [
                {
                    "date": d,
                    "scans": scans_by_day[d],
                    "signups": signups_by_day[d],
                    "events": events_by_day[d],
                }
                for d in day_keys
            ],
            "findings_by_severity": {
                "critical": by_sev.get("critical", 0),
                "high": by_sev.get("high", 0),
                "medium": by_sev.get("medium", 0),
                "low": by_sev.get("low", 0),
                "info": by_sev.get("info", 0),
            },
            "scans_by_status": by_scan_status,
        },
        "pending_approval": [public_user(user) for user in pending_approval],
        "recent_events": [
            {
                "id": event.id,
                "action": event.action,
                "actor_user_id": event.actor_user_id,
                "target_user_id": event.target_user_id,
                "created_at": event.created_at,
            }
            for event in recent_events
        ],
    }


class AdminSettingsPatch(BaseModel):
    auto_approve_on_signup: bool


class SuspendUserBody(BaseModel):
    reason: str | None = None


def _get_auto_approve_setting(db: Session) -> bool:
    row = get_system_setting(db, "auto_approve_on_signup")
    return bool(row and row.value.strip().lower() == "true")


@router.get("/settings")
def get_admin_settings(_: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    return {"auto_approve_on_signup": _get_auto_approve_setting(db)}


@router.patch("/settings")
def update_admin_settings(
    body: AdminSettingsPatch,
    request: Request,
    actor: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    before = {"auto_approve_on_signup": _get_auto_approve_setting(db)}
    new_val = "true" if body.auto_approve_on_signup else "false"
    set_system_setting(
        db,
        key="auto_approve_on_signup",
        value=new_val,
        actor_user_id=actor.id,
        reason="admin_settings_updated",
        commit=False,
    )
    after = {"auto_approve_on_signup": body.auto_approve_on_signup}
    audit(db, request, "admin_settings_updated", actor=actor, before=before, after=after, status_code=200)
    db.commit()
    return after


@router.get("/users")
def list_users(
    q: str | None = None,
    role: str | None = None,
    account_status: str | None = None,
    page: int = 1,
    page_size: int = 25,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    page = max(page, 1)
    page_size = min(max(page_size, 1), 100)
    all_items = list_users_v2(db, role=role, status=account_status, query=q)
    total = len(all_items)
    start = (page - 1) * page_size
    items = all_items[start : start + page_size]
    return {"items": [public_user(user) for user in items], "total": total, "page": page, "page_size": page_size}


@router.get("/users/{user_id}")
def get_user(user_id: str, _: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    user = get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    owned_projects = list_projects_v2(db, owner_user_id=user_id)
    owned_ids = {p.id for p in owned_projects}
    mem_rows = db.execute(
        text(
            "SELECT project_id, role FROM v_project_members_current "
            "WHERE user_id = :uid AND invite_status = 'accepted'"
        ),
        {"uid": user_id},
    ).all()
    member_role_map = {pid: mrole for pid, mrole in mem_rows if pid not in owned_ids}
    member_projects = list_projects_v2(db, ids=list(member_role_map.keys())) if member_role_map else []

    project_entries = [(p, "owner") for p in owned_projects] + [
        (p, member_role_map.get(p.id, "viewer")) for p in member_projects
    ]
    project_ids = [p.id for p, _ in project_entries]

    scan_counts: dict[str, int] = {}
    if project_ids:
        v_scans = table("v_scans_current", column("project_id"))
        for pid, cnt in db.execute(
            select(column("project_id"), func.count())
            .select_from(v_scans)
            .where(column("project_id").in_(project_ids))
            .group_by(column("project_id"))
        ).all():
            scan_counts[pid] = int(cnt)

    projects_payload = [
        {
            "id": p.id,
            "name": p.name,
            "role": member_role,
            "github_repo_full_name": p.github_repo_full_name,
            "security_level": p.security_level,
            "criticality": p.criticality,
            "auto_scan_on_push": bool(p.auto_scan_on_push),
            "scans_count": scan_counts.get(p.id, 0),
            "created_at": p.created_at,
        }
        for p, member_role in project_entries
    ]

    user_scans_count = int(
        db.execute(
            text("SELECT COUNT(*) FROM v_scans_current WHERE created_by_user_id = :uid"),
            {"uid": user_id},
        ).scalar()
        or 0
    )
    active_sessions_count = (
        db.scalar(
            select(func.count())
            .select_from(AuthSession)
            .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None), AuthSession.expires_at > utcnow())
        )
        or 0
    )
    activity_filter = or_(AuditEvent.target_user_id == user_id, AuditEvent.actor_user_id == user_id)
    total_activities = db.scalar(select(func.count()).select_from(AuditEvent).where(activity_filter)) or 0
    events = list(
        db.scalars(select(AuditEvent).where(activity_filter).order_by(AuditEvent.created_at.desc()).limit(25))
    )
    gh = get_active_github_connection(db, user_id)
    return {
        "user": public_user(user),
        "projects": projects_payload,
        "github_connection": (
            {
                "github_login": gh.github_login,
                "scopes": gh.scopes,
                "needs_reauth": bool(gh.needs_reauth),
                "connected_at": gh.connected_at,
            }
            if gh
            else None
        ),
        "stats": {
            "projects_count": len(projects_payload),
            "scans_count": int(user_scans_count),
            "active_sessions_count": int(active_sessions_count),
            "total_activities": int(total_activities),
        },
        "audit_events": [
            {
                "id": event.id,
                "action": event.action,
                "created_at": event.created_at,
                "before_state": event.before_state,
                "after_state": event.after_state,
                "ip_address": event.ip_address,
            }
            for event in events
        ],
    }


@router.get("/users/{user_id}/activities")
def get_user_activities(
    user_id: str,
    page: int = 1,
    page_size: int = 20,
    action: str | None = None,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    user = get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    page = max(page, 1)
    page_size = min(max(page_size, 1), 100)
    query = select(AuditEvent).where(or_(AuditEvent.target_user_id == user_id, AuditEvent.actor_user_id == user_id))
    if action and action.strip():
        query = query.where(AuditEvent.action.ilike(f"%{action.strip()}%"))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = list(
        db.scalars(query.order_by(AuditEvent.created_at.desc()).offset((page - 1) * page_size).limit(page_size))
    )
    total_pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": [serialize_audit_event(event) for event in items],
        "total": int(total),
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


@router.patch("/users/{user_id}")
def patch_user(
    user_id: str,
    body: UserPatch,
    request: Request,
    actor: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if body.role and target.id == actor.id:
        raise HTTPException(status_code=400, detail="Administrators cannot change their own role.")
    before = snapshot(target)
    client_ip = request.client.host if request.client else None

    new_name = body.display_name.strip() if body.display_name is not None else None
    new_email: str | None = None
    if body.email is not None and normalize_email(str(body.email)) != target.email:
        email = normalize_email(str(body.email))
        conflict = get_user_by_email(db, email)
        if conflict and conflict.id != target.id:
            raise HTTPException(status_code=409, detail="Email address is already in use.")
        new_email = email

    new_role: str | None = None
    if body.role is not None:
        if target.role == "admin" and body.role != "admin" and target.status == "active" and active_admin_count(db) <= 1:
            raise HTTPException(status_code=400, detail="The final active administrator cannot be demoted.")
        new_role = body.role

    if new_name is not None or new_email is not None:
        target = append_user_identity(
            db,
            target.id,
            display_name=new_name,
            email=new_email,
            actor_user_id=actor.id,
            reason="admin_user_profile_updated",
            commit=False,
        )
    if new_role is not None or new_email is not None:
        target = append_user_governance(
            db,
            target.id,
            role=new_role,
            status="pending_verification" if new_email is not None else None,
            clear_email_verified_at=new_email is not None,
            actor_user_id=actor.id,
            actor_role=actor.role,
            reason="admin_user_updated",
            ip_address=client_ip,
            commit=False,
        )
    if new_email is not None:
        db.execute(
            update(AuthSession)
            .where(AuthSession.user_id == target.id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=utcnow())
        )
        send_token_email(db, target, "verification")

    audit(db, request, "user_profile_updated", actor=actor, target=target, before=before, after=snapshot(target), status_code=200)
    db.commit()
    return {"user": public_user(target)}


def transition_user(
    user_id: str,
    new_status: str,
    action: str,
    template: str,
    subject: str,
    actor: UserView,
    request: Request,
    db: Session,
) -> dict:
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    before = snapshot(target)
    now = utcnow()
    client_ip = request.client.host if request.client else None

    if new_status == "active":
        if not target.email_verified_at:
            raise HTTPException(status_code=400, detail="Only verified accounts can be approved.")
    if new_status in ("deactivated", "suspended"):
        if target.id == actor.id:
            raise HTTPException(status_code=400, detail=f"Administrators cannot {new_status.rstrip('ed')}e their own account.")
        if target.role == "admin" and target.status == "active" and active_admin_count(db) <= 1:
            raise HTTPException(status_code=400, detail=f"The final active administrator cannot be {new_status}.")
        db.execute(
            update(AuthSession)
            .where(AuthSession.user_id == target.id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )

    updated = append_user_governance(
        db,
        target.id,
        status=new_status,
        approved_at=now if new_status == "active" else None,
        approved_by_user_id=actor.id if new_status == "active" else None,
        deactivated_at=now if new_status == "deactivated" else None,
        clear_deactivated_at=(new_status == "active"),
        actor_user_id=actor.id,
        actor_role=actor.role,
        reason=action,
        ip_address=client_ip,
        commit=False,
    )
    audit(db, request, action, actor=actor, target=updated, before=before, after=snapshot(updated), status_code=200)
    send_account_status(db, updated, new_status)
    db.commit()
    return {"user": public_user(updated)}


@router.post("/users/{user_id}/approve")
def approve_user(user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    return transition_user(
        user_id, "active", "user_approved", "account_approved", "Your VERITAS account is approved", actor, request, db
    )


@router.post("/users/{user_id}/reject")
def reject_user(user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    return transition_user(
        user_id, "rejected", "user_rejected", "account_rejected", "VERITAS account update", actor, request, db
    )


@router.post("/users/{user_id}/deactivate")
def deactivate_user(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    return transition_user(
        user_id,
        "deactivated",
        "user_deactivated",
        "account_deactivated",
        "Your VERITAS account was deactivated",
        actor,
        request,
        db,
    )


@router.post("/users/{user_id}/reactivate")
def reactivate_user(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    target = get_user_by_id(db, user_id)
    if not target or not target.email_verified_at:
        raise HTTPException(status_code=400, detail="Only previously verified users can be reactivated.")
    return transition_user(
        user_id,
        "active",
        "user_reactivated",
        "account_reactivated",
        "Your VERITAS account was reactivated",
        actor,
        request,
        db,
    )


@router.post("/users/{user_id}/suspend")
def suspend_user(
    user_id: str,
    request: Request,
    body: SuspendUserBody | None = Body(default=None),
    actor: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == actor.id:
        raise HTTPException(status_code=400, detail="Administrators cannot suspend their own account.")
    if target.role == "admin" and target.status == "active" and active_admin_count(db) <= 1:
        raise HTTPException(status_code=400, detail="The final active administrator cannot be suspended.")
    before = snapshot(target)
    now = utcnow()
    reason = (body.reason or "").strip() if body else ""
    db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == target.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    updated = append_user_governance(
        db,
        target.id,
        status="suspended",
        actor_user_id=actor.id,
        actor_role=actor.role,
        reason=reason or "user_suspended",
        ip_address=request.client.host if request.client else None,
        commit=False,
    )
    audit(
        db,
        request,
        "user_suspended",
        actor=actor,
        target=updated,
        before=before,
        after=snapshot(updated),
        payload={"reason": reason} if reason else None,
        status_code=200,
    )
    send_account_status(db, updated, "suspended")
    db.commit()
    return {"user": public_user(updated)}


@router.post("/users/{user_id}/unsuspend")
def unsuspend_user(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if not target.email_verified_at:
        raise HTTPException(status_code=400, detail="Only verified accounts can be unsuspended.")
    return transition_user(
        user_id,
        "active",
        "user_unsuspended",
        "account_reactivated",
        "Your VERITAS account was unsuspended",
        actor,
        request,
        db,
    )


@router.post("/users/{user_id}/revoke-sessions")
def revoke_user_sessions(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    res = db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == target.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    revoked_count = int(res.rowcount or 0)
    audit(
        db,
        request,
        "user_sessions_revoked",
        actor=actor,
        target=target,
        payload={"revoked_count": revoked_count},
        status_code=200,
    )
    db.commit()
    return {"revoked_count": revoked_count, "user": public_user(target)}


@router.post("/users/{user_id}/force-password-reset")
def force_user_password_reset(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    before = snapshot(target)
    updated = append_user_credential(
        db,
        target.id,
        force_password_reset=True,
        actor_user_id=actor.id,
        reason="admin_force_password_reset",
        commit=False,
    )
    db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == target.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    send_token_email(db, updated, "password_reset")
    audit(
        db,
        request,
        "user_force_password_reset",
        actor=actor,
        target=updated,
        before=before,
        after=snapshot(updated),
        status_code=200,
    )
    db.commit()
    return {"user": public_user(updated), "message": "Password reset email sent and active sessions revoked."}


@router.get("/users/{user_id}/sessions")
def list_user_sessions(user_id: str, _: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    user = get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    rows = list(
        db.scalars(
            select(AuthSession)
            .where(AuthSession.user_id == user_id)
            .order_by(AuthSession.last_seen_at.desc())
            .limit(30)
        )
    )
    return {
        "items": [
            {
                "id": s.id,
                "ip_address": s.ip_address,
                "user_agent": s.user_agent,
                "created_at": s.created_at,
                "last_seen_at": s.last_seen_at,
                "expires_at": s.expires_at,
                "revoked_at": s.revoked_at,
                "is_active": s.revoked_at is None and not is_expired(s.expires_at),
            }
            for s in rows
        ]
    }


@router.delete("/users/{user_id}/sessions/{session_id}")
def revoke_single_user_session(
    user_id: str,
    session_id: str,
    request: Request,
    actor: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    sess = db.get(AuthSession, session_id)
    if not sess or sess.user_id != user_id:
        raise HTTPException(status_code=404, detail="Session not found.")
    if sess.revoked_at is None:
        sess.revoked_at = utcnow()
    audit(
        db,
        request,
        "user_session_revoked",
        actor=actor,
        target=target,
        payload={"session_id": session_id, "ip_address": sess.ip_address},
        status_code=200,
    )
    db.commit()
    return {"revoked": True, "session_id": session_id}


@router.post("/users/{user_id}/verify-email")
def admin_verify_user_email(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    before = snapshot(target)
    now = utcnow()
    next_verified = target.email_verified_at or now
    next_status: str | None = None
    approved_at = None
    approved_by = None
    if target.status == "pending_verification":
        if _get_auto_approve_setting(db):
            next_status = "active"
            approved_at = now
            approved_by = actor.id
        else:
            next_status = "pending_approval"
    updated = append_user_governance(
        db,
        target.id,
        status=next_status,
        email_verified_at=next_verified,
        approved_at=approved_at,
        approved_by_user_id=approved_by,
        actor_user_id=actor.id,
        actor_role=actor.role,
        reason="user_email_verified_by_admin",
        ip_address=request.client.host if request.client else None,
        commit=False,
    )
    audit(
        db,
        request,
        "user_email_verified_by_admin",
        actor=actor,
        target=updated,
        before=before,
        after=snapshot(updated),
        status_code=200,
    )
    db.commit()
    return {"user": public_user(updated)}


@router.post("/users/{user_id}/resend-verification")
def admin_resend_verification(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.status != "pending_verification":
        raise HTTPException(status_code=400, detail="Only accounts pending verification can receive a verification email.")
    send_token_email(db, target, "verification")
    audit(db, request, "verification_resent", actor=actor, target=target, status_code=200)
    db.commit()
    return {"message": f"Verification email sent to {target.email}."}


@router.post("/users/{user_id}/revoke-github")
def admin_revoke_github(
    user_id: str, request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)
):
    target = get_user_by_id(db, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    gh = get_active_github_connection(db, user_id)
    if not gh:
        raise HTTPException(status_code=404, detail="No active GitHub connection found for this user.")
    mark_github_connection_flags(
        db,
        user_id,
        is_revoked=True,
        reason="user_github_revoked_by_admin",
        commit=False,
    )
    audit(
        db,
        request,
        "user_github_revoked_by_admin",
        actor=actor,
        target=target,
        payload={"github_login": gh.github_login},
        status_code=200,
    )
    db.commit()
    return {"revoked": True, "github_login": gh.github_login}


_serialize_audit_event = serialize_audit_event


@router.websocket("/audit-events/ws")
async def audit_events_ws(
    websocket: WebSocket,
    session: str | None = None,
    db: Session = Depends(db_session),
):
    """Real-time WebSocket endpoint streaming audit events instantly to connected admin consoles."""
    cookie_token = websocket.cookies.get("veritas_session") or session
    user = None
    if cookie_token:
        auth_row = db.scalar(
            select(AuthSession).where(
                AuthSession.token_hash == token_hash(cookie_token),
                AuthSession.revoked_at.is_(None),
            )
        )
        if auth_row and not is_expired(auth_row.expires_at):
            candidate = get_user_by_id(db, auth_row.user_id)
            if candidate and candidate.status == "active" and candidate.role == "admin":
                user = candidate

    if not user:
        await websocket.close(code=1008)
        return

    await audit_broadcaster.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "Subscribed to live audit events"})
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        logging.getLogger(__name__).debug("Audit websocket disconnected cleanly")
    except Exception as exc:
        logging.getLogger(__name__).debug("Audit websocket closed: %s", exc)
    finally:
        audit_broadcaster.disconnect(websocket)


@router.get("/audit-events")
def list_audit_events(
    actor_id: str | None = None,
    target_id: str | None = None,
    action: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    page: int = 1,
    page_size: int = 50,
    since: str | None = None,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """Append-only audit feed for administrators. Supports filters and live polling via `since`."""
    query = select(AuditEvent)
    if actor_id:
        query = query.where(AuditEvent.actor_user_id == actor_id)
    if target_id:
        query = query.where(AuditEvent.target_user_id == target_id)
    if action:
        query = query.where(AuditEvent.action == action)
    elif not category:
        # Routine HTTP access logs live in HTTP Traffic; keep Audit Trail focused on
        # identity, governance, workspace, and security/attack events by default.
        query = query.where(AuditEvent.action != "api_request")
    if category in ("attacks", "security"):
        query = query.where(
            or_(
                AuditEvent.action.like("api_sqli%"),
                AuditEvent.action.like("api_xss%"),
                AuditEvent.action.like("api_cmd%"),
                AuditEvent.action.like("api_path%"),
                AuditEvent.action.like("api_ssrf%"),
                AuditEvent.action.like("api_ssti%"),
                AuditEvent.action.like("api_open_redirect%"),
                AuditEvent.action.like("api_header%"),
                AuditEvent.action.like("api_csrf%"),
                AuditEvent.action.like("api_scanner%"),
                AuditEvent.action.like("api_auth_anomaly%"),
                AuditEvent.action.in_(["login_failed", "login_blocked_status", "rate_limited"]),
            )
        )
    elif category == "api":
        query = query.where(AuditEvent.action == "api_request")
    elif category == "auth":
        query = query.where(
            AuditEvent.action.in_(
                [
                    "login_succeeded",
                    "login_failed",
                    "login_blocked_status",
                    "logout",
                    "user_signed_up",
                    "email_verified",
                    "verification_resent",
                    "password_reset_requested",
                    "password_reset_completed",
                ]
            )
        )
    elif category == "auth_failures":
        query = query.where(
            AuditEvent.action.in_(["login_failed", "login_blocked_status", "rate_limited", "api_auth_anomaly"])
        )
    elif category == "admin":
        query = query.where(
            or_(
                AuditEvent.action.like("user_%"),
                AuditEvent.action.in_(["fs_list", "fs_download"]),
            )
        )
    elif category == "workspace":
        query = query.where(
            AuditEvent.action.in_(
                [
                    "project_created",
                    "project_updated",
                    "project_deleted",
                    "scan_started",
                    "github_connected",
                    "github_disconnected",
                    "github_oauth_failed",
                    "github_repo_attached",
                    "github_repo_rejected",
                ]
            )
        )
    # Always suppress internal frontend polling telemetry from the audit feed
    query = query.where(
        ~AuditEvent.context_json.like('%"/admin/audit-stats"%'),
        ~AuditEvent.context_json.like('%"/admin/rate-limits"%'),
        ~AuditEvent.context_json.like('%"/admin/security-analyze"%'),
    )
    if since:
        try:
            since_dt = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid since timestamp.") from None
        query = query.where(AuditEvent.created_at > since_dt)

    limit = min(max(page_size, 1), 200)
    page = max(page, 1)
    # Severity is derived at serialize time; when filtering, over-fetch then filter in Python.
    if severity:
        events_all = list(db.scalars(query.order_by(AuditEvent.created_at.desc()).limit(500)))
        user_ids = {uid for event in events_all for uid in (event.actor_user_id, event.target_user_id) if uid}
        users: dict[str, UserView] = {}
        for uid in user_ids:
            u = get_user_by_id(db, uid)
            if u:
                users[uid] = u
        serialized = [_serialize_audit_event(event, users) for event in events_all]
        filtered = [item for item in serialized if item.get("severity") == severity]
        total = len(filtered)
        start = (page - 1) * limit
        items = filtered[start : start + limit]
        return {
            "items": items,
            "page": page,
            "page_size": limit,
            "total": total,
            "server_time": utcnow(),
        }

    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    events = list(db.scalars(query.order_by(AuditEvent.created_at.desc()).offset((page - 1) * limit).limit(limit)))

    user_ids = {uid for event in events for uid in (event.actor_user_id, event.target_user_id) if uid}
    users = {}
    for uid in user_ids:
        u = get_user_by_id(db, uid)
        if u:
            users[uid] = u

    return {
        "items": [_serialize_audit_event(event, users) for event in events],
        "page": page,
        "page_size": limit,
        "total": total,
        "server_time": utcnow(),
    }


@router.get("/audit-stats")
def get_audit_stats(_: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    """KPI metrics for the audit console across 24h and 7d horizons."""
    now = utcnow()
    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)

    poll_exclude = and_(
        ~AuditEvent.context_json.like('%"/admin/audit-stats"%'),
        ~AuditEvent.context_json.like('%"/admin/rate-limits"%'),
        ~AuditEvent.context_json.like('%"/admin/security-analyze"%'),
    )

    total_24h = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_24h, poll_exclude)) or 0
    total_7d = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_7d, poll_exclude)) or 0

    attack_filter = or_(
        AuditEvent.action.like("api_sqli%"),
        AuditEvent.action.like("api_xss%"),
        AuditEvent.action.like("api_cmd%"),
        AuditEvent.action.like("api_path%"),
        AuditEvent.action.like("api_ssrf%"),
        AuditEvent.action.like("api_ssti%"),
        AuditEvent.action.like("api_open_redirect%"),
        AuditEvent.action.like("api_header%"),
        AuditEvent.action.like("api_csrf%"),
        AuditEvent.action.like("api_scanner%"),
        AuditEvent.action.like("api_auth_anomaly%"),
    )
    attacks_24h = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_24h, attack_filter)) or 0
    attacks_7d = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_7d, attack_filter)) or 0

    failures_filter = AuditEvent.action.in_(["login_failed", "login_blocked_status", "rate_limited", "api_auth_anomaly"])
    failures_24h = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_24h, failures_filter)) or 0
    failures_7d = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_7d, failures_filter)) or 0

    unique_ips_24h = db.scalar(select(func.count(func.distinct(AuditEvent.ip_address))).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_24h, AuditEvent.ip_address.is_not(None))) or 0
    unique_ips_7d = db.scalar(select(func.count(func.distinct(AuditEvent.ip_address))).select_from(AuditEvent).where(AuditEvent.created_at >= cutoff_7d, AuditEvent.ip_address.is_not(None))) or 0

    http_24h = db.scalar(select(func.count()).select_from(HttpRequestEvent).where(HttpRequestEvent.created_at >= cutoff_24h)) or 0
    http_7d = db.scalar(select(func.count()).select_from(HttpRequestEvent).where(HttpRequestEvent.created_at >= cutoff_7d)) or 0

    return {
        "timeframe_24h": {
            "total_events": total_24h,
            "http_requests": http_24h or total_24h,
            "attacks_flagged": attacks_24h,
            "auth_failures": failures_24h,
            "unique_ips": unique_ips_24h,
        },
        "timeframe_7d": {
            "total_events": total_7d,
            "http_requests": http_7d or total_7d,
            "attacks_flagged": attacks_7d,
            "auth_failures": failures_7d,
            "unique_ips": unique_ips_7d,
        },
        "server_time": now,
    }


@router.get("/http-requests")
def list_http_requests(
    severity: str | None = None,
    classification: str | None = None,
    flagged: bool = False,
    q: str | None = None,
    page: int = 1,
    page_size: int = 50,
    since: str | None = None,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """Live HTTP telemetry feed (metadata only)."""
    query = select(HttpRequestEvent)
    if severity:
        query = query.where(HttpRequestEvent.severity == severity)
    if classification:
        query = query.where(HttpRequestEvent.classification == classification)
    elif flagged:
        query = query.where(HttpRequestEvent.classification != "clean")
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        query = query.where(HttpRequestEvent.path.ilike(pattern))
    if since:
        try:
            since_dt = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid since timestamp.") from None
        query = query.where(HttpRequestEvent.created_at > since_dt)

    limit = min(max(page_size, 1), 100)
    page = max(page, 1)
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    events = list(
        db.scalars(query.order_by(HttpRequestEvent.created_at.desc()).offset((page - 1) * limit).limit(limit))
    )
    return {
        "items": [serialize_http_event(event) for event in events],
        "page": page,
        "page_size": limit,
        "total": total,
        "has_more": page * limit < total,
        "server_time": utcnow(),
    }


@router.get("/security-overview")
def security_overview(_: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    """Aggregates for the admin Security dashboard (live Safe/Warning/Critical)."""
    now = utcnow()
    window_15 = now - timedelta(minutes=15)
    window_60 = now - timedelta(minutes=60)

    recent_15 = list(
        db.scalars(select(HttpRequestEvent).where(HttpRequestEvent.created_at >= window_15))
    )
    recent_60 = list(
        db.scalars(
            select(HttpRequestEvent)
            .where(HttpRequestEvent.created_at >= window_60)
            .order_by(HttpRequestEvent.created_at.asc())
        )
    )

    by_severity: dict[str, int] = defaultdict(int)
    by_class: dict[str, int] = defaultdict(int)
    for event in recent_15:
        by_severity[event.severity] += 1
        by_class[event.classification] += 1

    critical_n = by_severity.get("critical", 0)
    high_n = by_severity.get("high", 0)
    medium_n = by_severity.get("medium", 0)
    # weak_headers alone should not flip the whole board to warning
    hard_families = tuple(f for f in ATTACK_FAMILIES if f != "weak_headers")
    suspect_n = sum(by_class.get(k, 0) for k in hard_families)

    if critical_n > 0 or by_class.get("sqli", 0) > 0 or by_class.get("cmd_inject", 0) > 0:
        status = "critical"
        reason = f"{critical_n or suspect_n} critical / exploit-class signal(s) in the last 15 minutes"
    elif high_n > 0 or medium_n > 0 or suspect_n > 0:
        status = "warning"
        reason = f"{suspect_n or high_n + medium_n} elevated request(s) in the last 15 minutes"
    else:
        status = "safe"
        reason = "No suspicious HTTP patterns in the last 15 minutes"

    # 1-minute buckets for the last hour (UTC-normalized keys)
    counts_by_minute: dict[str, int] = defaultdict(int)
    for event in recent_60:
        counts_by_minute[_minute_key(event.created_at)] += 1
    buckets = []
    base = ensure_utc(window_60).replace(second=0, microsecond=0)
    for i in range(60):
        start = base + timedelta(minutes=i)
        key = _minute_key(start)
        buckets.append({"t": key, "count": counts_by_minute.get(key, 0)})

    suspicious = list(
        db.scalars(
            select(HttpRequestEvent)
            .where(
                HttpRequestEvent.created_at >= window_15,
                HttpRequestEvent.classification != "clean",
            )
            .order_by(HttpRequestEvent.created_at.desc())
            .limit(20)
        )
    )
    if len(suspicious) < 20:
        extra = list(
            db.scalars(
                select(HttpRequestEvent)
                .where(
                    HttpRequestEvent.created_at >= window_15,
                    HttpRequestEvent.severity.in_(["critical", "high", "medium"]),
                )
                .order_by(HttpRequestEvent.created_at.desc())
                .limit(20)
            )
        )
        seen = {e.id for e in suspicious}
        for e in extra:
            if e.id not in seen:
                suspicious.append(e)
            if len(suspicious) >= 20:
                break

    hit_families = [k for k in ATTACK_FAMILIES if by_class.get(k, 0) > 0]

    user_count = int(db.execute(text("SELECT COUNT(*) FROM v_users_current")).scalar() or 0)
    audit_15 = (
        db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.created_at >= window_15)) or 0
    )

    by_classification = {"clean": by_class.get("clean", 0)}
    for fam in ATTACK_FAMILIES:
        by_classification[fam] = by_class.get(fam, 0)

    return {
        "status": status,
        "reason": reason,
        "window_minutes": 15,
        "totals_15m": {
            "requests": len(recent_15),
            "suspicious": suspect_n,
            "by_severity": {
                "info": by_severity.get("info", 0),
                "low": by_severity.get("low", 0),
                "medium": by_severity.get("medium", 0),
                "high": by_severity.get("high", 0),
                "critical": by_severity.get("critical", 0),
            },
            "by_classification": by_classification,
        },
        "volume_60m": buckets,
        "recent_suspicious": [serialize_http_event(e) for e in suspicious[:20]],
        "hit_families": hit_families,
        "modules": {
            "user_system": {"users": user_count, "audit_events_15m": audit_15},
            "http_collection": {"requests_15m": len(recent_15), "requests_60m": len(recent_60)},
            "detection": {"suspicious_15m": suspect_n},
        },
        "server_time": now,
    }


@router.post("/security-analyze")
def security_analyze(_: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    """AI agent: analyze recent HTTP telemetry and suggest countermeasures (Groq, fail-open)."""
    now = utcnow()
    window_15 = now - timedelta(minutes=15)

    # Full-window aggregates (same scope as the Security dashboard 15m totals)
    all_15 = list(
        db.scalars(select(HttpRequestEvent).where(HttpRequestEvent.created_at >= window_15))
    )
    by_severity: dict[str, int] = defaultdict(int)
    by_class: dict[str, int] = defaultdict(int)
    for event in all_15:
        by_severity[event.severity] += 1
        by_class[event.classification] += 1

    # Newest subset only — keeps the Groq prompt small
    sample_rows = sorted(all_15, key=lambda e: e.created_at or now, reverse=True)[:40]
    sample = []
    for event in sample_rows:
        sample.append(
            {
                "method": event.method,
                "path": (event.path or "")[:200],
                "status_code": event.status_code,
                "classification": event.classification,
                "severity": event.severity,
                "signals": (event.signals or "")[:300],
                "ip": event.ip_address,
            }
        )

    hard_families = tuple(f for f in ATTACK_FAMILIES if f != "weak_headers")
    suspicious = sum(by_class.get(k, 0) for k in hard_families)

    context = {
        "window": "last_15_minutes",
        "request_count": len(all_15),
        "suspicious_count": suspicious,
        "by_classification": dict(by_class),
        "by_severity": dict(by_severity),
        "sample_requests": sample,
        "sample_note": f"Showing {len(sample)} newest of {len(all_15)} requests in window",
    }
    result = analyze_http_security(context)
    result["analyzed_at"] = now
    result["sample_size"] = len(sample)
    result["request_count"] = len(all_15)
    return result


@router.get("/fs/mounts")
def fs_mounts(request: Request, actor: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    """List real mounted disks available for the admin Files browser."""
    mounts = list_mounts()
    audit(
        db,
        request,
        "fs_list",
        actor=actor,
        after={"op": "mounts", "count": len(mounts)},
        status_code=200,
    )
    db.commit()
    return {"mounts": mounts, "server_time": utcnow()}


@router.get("/fs/list")
def fs_list(
    request: Request,
    root: str = "/",
    path: str = "",
    limit: int = 500,
    offset: int = 0,
    actor: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """List directory entries under an allowed mount root."""
    try:
        root_norm = normalize_root(root)
        data = list_dir(root_norm, path, limit=limit, offset=offset)
    except HTTPException as exc:
        audit(
            db,
            request,
            "fs_list",
            actor=actor,
            after={"op": "list", "root": root, "path": path, "error": exc.detail},
            status_code=exc.status_code,
        )
        db.commit()
        raise
    audit(
        db,
        request,
        "fs_list",
        actor=actor,
        after={
            "op": "list",
            "root": data.get("root"),
            "path": data.get("path"),
            "total": data.get("total"),
        },
        status_code=200,
    )
    db.commit()
    data["server_time"] = utcnow()
    return data


@router.get("/fs/download")
def fs_download(
    request: Request,
    root: str = "/",
    path: str = "",
    actor: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """Download a single file from an allowed mount (secret paths blocked)."""
    try:
        root_norm = normalize_root(root)
        file_path = resolve_download(root_norm, path)
    except HTTPException as exc:
        audit(
            db,
            request,
            "fs_download",
            actor=actor,
            after={"op": "download", "root": root, "path": path, "error": exc.detail},
            status_code=exc.status_code,
        )
        db.commit()
        raise
    audit(
        db,
        request,
        "fs_download",
        actor=actor,
        after={
            "op": "download",
            "root": root_norm,
            "path": path,
            "name": file_path.name,
            "size": file_path.stat().st_size,
        },
        status_code=200,
    )
    db.commit()
    return FileResponse(
        path=str(file_path),
        filename=file_path.name,
        media_type="application/octet-stream",
    )


_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp"}
_TEXT_EXTS = {
    ".txt", ".md", ".log", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf",
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".css", ".scss", ".html", ".htm",
    ".xml", ".csv", ".tsv", ".sh", ".bash", ".zsh", ".sql", ".service", ".dockerfile",
    ".gitignore", ".gitattributes", ".lock",
}
_PREVIEW_MAX_BYTES = 262144  # 256 KB


@router.get("/fs/preview")
def fs_preview(
    request: Request,
    root: str = "/",
    path: str = "",
    actor: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """Return safe live preview metadata and content (text/code/image/pdf) for a host file."""
    import mimetypes

    try:
        root_norm = normalize_root(root)
        file_path = resolve_download(root_norm, path)
    except HTTPException as exc:
        audit(
            db,
            request,
            "fs_preview",
            actor=actor,
            after={"op": "preview", "root": root, "path": path, "error": exc.detail},
            status_code=exc.status_code,
        )
        db.commit()
        raise

    size = int(file_path.stat().st_size)
    ext = file_path.suffix.lower()
    mime, _ = mimetypes.guess_type(file_path.name)
    mime = mime or "application/octet-stream"

    audit(
        db,
        request,
        "fs_preview",
        actor=actor,
        after={"op": "preview", "root": root_norm, "path": path, "name": file_path.name, "size": size},
        status_code=200,
    )
    db.commit()

    if ext in _IMAGE_EXTS:
        return {"kind": "image", "name": file_path.name, "mime": mime, "size": size, "truncated": False}
    if ext == ".pdf":
        return {"kind": "pdf", "name": file_path.name, "mime": "application/pdf", "size": size, "truncated": False}

    try:
        with open(file_path, "rb") as fh:
            chunk = fh.read(_PREVIEW_MAX_BYTES + 1)
    except OSError as exc:
        raise HTTPException(status_code=500, detail="Unable to read file.") from exc

    truncated = len(chunk) > _PREVIEW_MAX_BYTES
    sample = chunk[:_PREVIEW_MAX_BYTES]
    is_text = ext in _TEXT_EXTS or file_path.name.lower() in {"dockerfile", "makefile", "procfile", "readme", "license"}
    if not is_text and b"\x00" not in sample:
        try:
            sample.decode("utf-8")
            is_text = True
        except UnicodeDecodeError:
            is_text = False

    if is_text:
        text = sample.decode("utf-8", errors="replace")
        return {
            "kind": "text",
            "name": file_path.name,
            "mime": mime if mime.startswith("text/") else "text/plain",
            "size": size,
            "truncated": truncated,
            "content": text,
        }

    return {"kind": "binary", "name": file_path.name, "mime": mime, "size": size, "truncated": False}


@router.get("/fs/raw")
def fs_raw(
    root: str = "/",
    path: str = "",
    _: UserView = Depends(require_admin),
):
    """Serve inline image or PDF bytes for live preview (secret paths blocked)."""
    import mimetypes

    root_norm = normalize_root(root)
    file_path = resolve_download(root_norm, path)
    ext = file_path.suffix.lower()
    mime, _ = mimetypes.guess_type(file_path.name)
    if ext == ".svg":
        mime = "image/svg+xml"
    elif ext == ".pdf":
        mime = "application/pdf"
    elif ext in _IMAGE_EXTS:
        mime = mime or "image/png"
    else:
        raise HTTPException(status_code=415, detail="Inline preview only supports images and PDFs.")
    return FileResponse(path=str(file_path), media_type=mime)


@router.get("/rate-limits")
def get_rate_limits(_: UserView = Depends(require_admin)):
    """Returns active rate limiting rules, configurations, and trigger statistics."""
    from app.core.rate_limit import rate_limiter

    return {
        "enabled": True,
        "rules": rate_limiter.get_rules_info(),
        "total_throttled": sum(rate_limiter.stats.values()),
        "active_buckets": len(rate_limiter.events),
    }


@router.get("/threat-intel/status")
def admin_threat_intel_status(
    db: Session = Depends(db_session),
    _admin: UserView = Depends(require_admin),
) -> dict:
    from app.services.threat_intel import get_threat_intel_status

    return get_threat_intel_status(db)


@router.post("/threat-intel/sync")
def admin_threat_intel_sync(
    include_bulk_epss: bool = False,
    db: Session = Depends(db_session),
    _admin: UserView = Depends(require_admin),
) -> dict:
    from app.services.threat_intel import sync_threat_intel_feeds

    return sync_threat_intel_feeds(db, include_bulk_epss=include_bulk_epss)


class BlockedIpCreateIn(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    reason: str = Field(default="Manually quarantined by administrator", max_length=512)
    expires_in_minutes: int | None = Field(default=60, ge=1, le=525600)


@router.get("/security/blocked-ips")
def get_blocked_ips(_: UserView = Depends(require_admin), db: Session = Depends(db_session)):
    items = list_blocked_ips(db)
    return {"items": items, "blocked_ips": items, "total": len(items)}


@router.post("/security/blocked-ips")
def add_blocked_ip(
    payload: BlockedIpCreateIn,
    admin: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    row = block_ip_address(
        db,
        ip_address=payload.ip_address,
        reason=payload.reason,
        attack_category="manual",
        expires_in_minutes=payload.expires_in_minutes,
        created_by=admin.email,
    )
    return {
        "blocked_ip": {
            "ip_address": row.ip_address,
            "reason": row.reason,
            "attack_category": row.attack_category,
            "hit_count": row.hit_count,
            "blocked_at": row.blocked_at,
            "expires_at": row.expires_at,
            "created_by": row.created_by,
        }
    }


@router.delete("/security/blocked-ips/{ip_address}")
def remove_blocked_ip(
    ip_address: str,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    removed = unblock_ip_address(db, ip_address)
    return {"unblocked": removed, "ip_address": ip_address}


# ============================================================================
# Admin Notifications Studio (Updates, Promotions, Alerts, Direct Messages)
# ============================================================================


from app.schemas.workspace import AdminNotificationCreate
from app.services import notifications as notif_svc


@router.post("/notifications")
def admin_send_notifications(
    payload: AdminNotificationCreate,
    request: Request,
    admin: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    result = notif_svc.admin_dispatch_notifications(
        db,
        admin,
        category=payload.category,
        priority=payload.priority,
        audience=payload.audience,
        user_ids=payload.user_ids,
        emails=payload.emails,
        title=payload.title,
        body=payload.body,
        action_url=payload.action_url,
        action_label=payload.action_label,
        send_email=payload.send_email,
    )
    audit(
        db,
        request,
        "admin_notifications_dispatched",
        actor=admin,
        after={
            "category": payload.category,
            "priority": payload.priority,
            "audience": payload.audience,
            "delivered_count": result["delivered_count"],
            "batch_id": result["batch_id"],
        },
        status_code=200,
    )
    db.commit()
    return result


@router.get("/notifications/history")
def admin_notifications_history(
    limit: int = 40,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    items = notif_svc.list_admin_notification_history(db, limit=min(max(limit, 1), 100))
    return {"items": items, "total": len(items)}


# ============================================================================
# Admin Immutable State History Ledger & Integrity Chain
# ============================================================================


@router.get("/state-history")
def admin_state_history(
    entity_type: str | None = None,
    entity_id: str | None = None,
    actor_user_id: str | None = None,
    next_status: str | None = None,
    page: int = 1,
    page_size: int = 50,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """Query the append-only SHA-256 hash-chained state transition ledger."""
    return query_state_history(
        db,
        entity_type=entity_type,
        entity_id=entity_id,
        actor_user_id=actor_user_id,
        next_status=next_status,
        page=max(1, page),
        page_size=min(max(1, page_size), 500),
    )


@router.get("/state-history/export.csv")
def admin_state_history_export_csv(
    entity_type: str | None = None,
    entity_id: str | None = None,
    actor_user_id: str | None = None,
    limit: int = 5000,
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """Stream immutable state history ledger as CSV."""
    return StreamingResponse(
        iter_state_history_csv(
            db,
            entity_type=entity_type,
            entity_id=entity_id,
            actor_user_id=actor_user_id,
            limit=min(max(1, limit), 10000),
        ),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="veritas-state-history.csv"'},
    )


@router.get("/state-history/verify-chain")
def admin_verify_state_history_chain(
    _: UserView = Depends(require_admin),
    db: Session = Depends(db_session),
):
    """Verify full SHA-256 tamper-evidence hash chain across entity_state_history."""
    return verify_state_history_chain(db)

