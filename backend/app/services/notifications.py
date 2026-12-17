from __future__ import annotations

import json
import logging
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import PUBLIC_APP_URL
from app.core.logging import log_action
from app.core.time import ensure_utc, to_iso_utc, utcnow
from app.models import AppNotification, Project, ProjectMember, Scan, User
from app.services.ws_hub import workspace_broadcaster

logger = logging.getLogger(__name__)

VALID_CATEGORIES = ("scan", "alert", "update", "promotion", "message", "team_invite")
VALID_PRIORITIES = ("low", "normal", "high", "critical")

DEFAULT_NOTIFICATION_PREFS: dict[str, bool] = {
    "notify_on_scan_started": False,
    "notify_on_scan_completed": True,
    "notify_on_scan_failed": True,
    "notify_on_critical_findings": True,
    "receive_admin_updates": True,
    "receive_admin_promotions": True,
    "receive_admin_alerts": True,
}


def sanitize_action_url(raw: str | None) -> str | None:
    """Allow only single-leading-slash relative app paths or same-origin URLs."""
    text = (raw or "").strip()
    if not text:
        return None
    if text.startswith("/") and not text.startswith("//"):
        return text[:512]
    origin = (PUBLIC_APP_URL or "").strip().rstrip("/")
    if origin and (text == origin or text.startswith(f"{origin}/")):
        rel = text[len(origin) :] or "/"
        if rel.startswith("/") and not rel.startswith("//"):
            return rel[:512]
    return None


def get_user_notification_prefs(user: User) -> dict[str, bool]:
    prefs = dict(DEFAULT_NOTIFICATION_PREFS)
    raw = getattr(user, "notification_prefs_json", None)
    if not raw:
        return prefs
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            for k in DEFAULT_NOTIFICATION_PREFS:
                if k in parsed:
                    prefs[k] = bool(parsed[k])
    except Exception:
        return prefs
    return prefs


def update_user_notification_prefs(db: Session, user: User, updates: dict[str, bool | None]) -> dict[str, bool]:
    prefs = get_user_notification_prefs(user)
    for k, val in updates.items():
        if k in DEFAULT_NOTIFICATION_PREFS and val is not None:
            prefs[k] = bool(val)
    user.notification_prefs_json = json.dumps(prefs)
    db.add(user)
    db.commit()
    db.refresh(user)
    return prefs


def _unread_count(db: Session, user_id: str) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(AppNotification)
            .where(
                AppNotification.user_id == user_id,
                AppNotification.read_at.is_(None),
                AppNotification.archived_at.is_(None),
            )
        )
        or 0
    )


def _sender_payload(sender: User | None) -> dict[str, Any] | None:
    if not sender:
        return None
    return {
        "id": sender.id,
        "display_name": sender.display_name,
        "username": getattr(sender, "username", None),
        "avatar": getattr(sender, "avatar", "slate") or "slate",
        "role": sender.role,
    }


def public_notification(row: AppNotification, sender: User | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if getattr(row, "metadata_json", None):
        try:
            loaded = json.loads(row.metadata_json or "{}")
            if isinstance(loaded, dict):
                meta = loaded
        except Exception:
            meta = {}
    return {
        "id": row.id,
        "user_id": row.user_id,
        "scan_id": row.scan_id,
        "project_id": getattr(row, "project_id", None),
        "sender_user_id": getattr(row, "sender_user_id", None),
        "sender": _sender_payload(sender),
        "category": getattr(row, "category", "scan") or "scan",
        "priority": getattr(row, "priority", "normal") or "normal",
        "title": row.title,
        "body": row.body or "",
        "action_url": getattr(row, "action_url", None),
        "action_label": getattr(row, "action_label", None),
        "metadata": meta,
        "read_at": to_iso_utc(row.read_at) if row.read_at else None,
        "archived_at": to_iso_utc(getattr(row, "archived_at", None))
        if getattr(row, "archived_at", None)
        else None,
        "created_at": to_iso_utc(row.created_at) if row.created_at else None,
    }


def create_notification(
    db: Session,
    *,
    user_id: str,
    category: str = "scan",
    title: str,
    body: str = "",
    priority: str = "normal",
    sender: User | None = None,
    sender_user_id: str | None = None,
    project_id: str | None = None,
    scan_id: str | None = None,
    action_url: str | None = None,
    action_label: str | None = None,
    metadata: dict[str, Any] | None = None,
    commit: bool = True,
    broadcast: bool = True,
) -> AppNotification:
    cat = category if category in VALID_CATEGORIES else "scan"
    prio = priority if priority in VALID_PRIORITIES else "normal"
    row = AppNotification(
        user_id=user_id,
        scan_id=scan_id,
        project_id=project_id,
        sender_user_id=sender.id if sender else sender_user_id,
        category=cat,
        priority=prio,
        title=title[:256],
        body=body[:4000],
        action_url=sanitize_action_url(action_url),
        action_label=(action_label or "").strip()[:64] or None,
        metadata_json=json.dumps(metadata) if metadata else None,
    )
    db.add(row)
    if commit:
        db.commit()
        db.refresh(row)
    else:
        db.flush()

    if broadcast:
        unread = _unread_count(db, user_id)
        workspace_broadcaster.broadcast_to_users(
            {user_id},
            {
                "type": "notification_created",
                "notification": public_notification(row, sender=sender),
                "unread_count": unread,
            },
        )
    return row


def list_user_notifications(
    db: Session,
    user: User,
    *,
    category: str | None = None,
    unread_only: bool = False,
    limit: int = 80,
) -> dict[str, Any]:
    limit = min(max(limit, 1), 200)
    base_stmt = select(AppNotification).where(
        AppNotification.user_id == user.id,
        AppNotification.archived_at.is_(None),
    )
    all_rows = list(db.scalars(base_stmt.order_by(AppNotification.created_at.desc()).limit(250)).all())

    category_counts: dict[str, int] = {k: 0 for k in VALID_CATEGORIES}
    unread_total = 0
    for r in all_rows:
        cat = getattr(r, "category", "scan") or "scan"
        if cat in category_counts:
            category_counts[cat] += 1
        if r.read_at is None:
            unread_total += 1

    filtered = all_rows
    if category and category != "all":
        filtered = [r for r in filtered if (getattr(r, "category", "scan") or "scan") == category]
    if unread_only:
        filtered = [r for r in filtered if r.read_at is None]
    filtered = filtered[:limit]

    sender_ids = {r.sender_user_id for r in filtered if getattr(r, "sender_user_id", None)}
    senders: dict[str, User] = {}
    if sender_ids:
        for s in db.scalars(select(User).where(User.id.in_(sender_ids))).all():
            senders[s.id] = s

    return {
        "items": [public_notification(r, senders.get(getattr(r, "sender_user_id", "") or "")) for r in filtered],
        "unread_count": unread_total,
        "category_counts": category_counts,
        "total": len(all_rows),
    }


def mark_notification_read(db: Session, user: User, notification_id: str) -> dict[str, Any] | None:
    row = db.scalar(
        select(AppNotification).where(
            AppNotification.id == notification_id,
            AppNotification.user_id == user.id,
        )
    )
    if not row:
        return None
    if row.read_at is None:
        row.read_at = utcnow()
        db.add(row)
        db.commit()
        db.refresh(row)
    unread = _unread_count(db, user.id)
    workspace_broadcaster.broadcast_to_users(
        {user.id},
        {"type": "notifications_unread_count", "unread_count": unread},
    )
    sender = db.get(User, row.sender_user_id) if getattr(row, "sender_user_id", None) else None
    return public_notification(row, sender=sender)


def mark_all_notifications_read(db: Session, user: User) -> int:
    rows = list(
        db.scalars(
            select(AppNotification).where(
                AppNotification.user_id == user.id,
                AppNotification.read_at.is_(None),
                AppNotification.archived_at.is_(None),
            )
        ).all()
    )
    now = utcnow()
    for r in rows:
        r.read_at = now
        db.add(r)
    if rows:
        db.commit()
    workspace_broadcaster.broadcast_to_users(
        {user.id},
        {"type": "notifications_unread_count", "unread_count": 0},
    )
    return len(rows)


def archive_notification(db: Session, user: User, notification_id: str) -> bool:
    row = db.scalar(
        select(AppNotification).where(
            AppNotification.id == notification_id,
            AppNotification.user_id == user.id,
        )
    )
    if not row:
        return False
    row.archived_at = utcnow()
    if row.read_at is None:
        row.read_at = row.archived_at
    db.add(row)
    db.commit()
    unread = _unread_count(db, user.id)
    workspace_broadcaster.broadcast_to_users(
        {user.id},
        {"type": "notifications_unread_count", "unread_count": unread},
    )
    return True


def _accepted_project_recipients(db: Session, project: Project, extra_user: User | None = None) -> list[User]:
    ids: set[str] = {project.owner_user_id}
    if extra_user:
        ids.add(extra_user.id)
    for uid in db.scalars(
        select(ProjectMember.user_id).where(
            ProjectMember.project_id == project.id,
            ProjectMember.invite_status == "accepted",
        )
    ).all():
        if uid:
            ids.add(uid)
    users = list(db.scalars(select(User).where(User.id.in_(ids), User.status == "active")).all())
    return users


def notify_scan_started(db: Session, scan: Scan, project: Project, triggered_by: User | None) -> None:
    if not getattr(scan, "notify_in_app", True):
        return
    recipients = _accepted_project_recipients(db, project, triggered_by)
    ref_label = f" ({scan.ref})" if getattr(scan, "ref", None) else ""
    report_url = f"/user/projects/{project.id}/scans/{scan.id}"
    for recipient in recipients:
        prefs = get_user_notification_prefs(recipient)
        if not prefs.get("notify_on_scan_started", False):
            continue
        create_notification(
            db,
            user_id=recipient.id,
            category="scan",
            priority="normal",
            title=f"Scan started · {project.name}{ref_label}",
            body=f"Running {scan.security_level or 'strict'} security scan on {scan.target}.",
            project_id=project.id,
            scan_id=scan.id,
            action_url=report_url,
            action_label="Watch scan",
            metadata={"event": "scan_started", "ref": scan.ref, "source": scan.source},
        )


def notify_scan_finished_all(
    db: Session,
    scan: Scan,
    project: Project,
    actor: User | None,
    summary: dict[str, Any],
) -> None:
    count = int(summary.get("findings_count") or 0)
    kev_count = int(summary.get("kev_count") or 0)
    by_sev = summary.get("by_severity") if isinstance(summary.get("by_severity"), dict) else {}
    crit_high = int(by_sev.get("critical") or 0) + int(by_sev.get("high") or 0)
    status_val = (scan.status or "unknown").lower()
    status_label = status_val.replace("_", " ")
    ref_suffix = f" ({scan.ref})" if getattr(scan, "ref", None) else ""
    report_url = f"/user/projects/{project.id}/scans/{scan.id}"
    recipients = _accepted_project_recipients(db, project, actor)

    if getattr(scan, "notify_in_app", True):
        for recipient in recipients:
            prefs = get_user_notification_prefs(recipient)
            if status_val == "failed":
                if prefs.get("notify_on_scan_failed", True):
                    create_notification(
                        db,
                        user_id=recipient.id,
                        category="alert",
                        priority="high",
                        title=f"Scan failed · {project.name}{ref_suffix}",
                        body=scan.error_message or f"Scan ended with status '{status_label}'.",
                        project_id=project.id,
                        scan_id=scan.id,
                        action_url=report_url,
                        action_label="Inspect failure",
                        metadata={"event": "scan_failed", "ref": scan.ref, "findings_count": count},
                    )
            elif prefs.get("notify_on_scan_completed", True):
                create_notification(
                    db,
                    user_id=recipient.id,
                    category="scan",
                    priority="normal",
                    title=f"Scan finished · {project.name}{ref_suffix}",
                    body=f"{status_label} · {count} finding{'s' if count != 1 else ''}",
                    project_id=project.id,
                    scan_id=scan.id,
                    action_url=report_url,
                    action_label="Open scan",
                    metadata={"event": "scan_completed", "ref": scan.ref, "findings_count": count},
                )

            if status_val != "cancelled" and (kev_count > 0 or int(by_sev.get("critical") or 0) > 0):
                if prefs.get("notify_on_critical_findings", True):
                    create_notification(
                        db,
                        user_id=recipient.id,
                        category="alert",
                        priority="critical",
                        title=f"Critical risk alert · {project.name}{ref_suffix}",
                        body=(
                            f"Detected {kev_count} CISA KEV exploit(s) and {crit_high} high/critical finding(s)."
                        ),
                        project_id=project.id,
                        scan_id=scan.id,
                        action_url=report_url,
                        action_label="Review risks",
                        metadata={"event": "critical_alert", "kev_count": kev_count, "crit_high": crit_high},
                    )

    if getattr(scan, "notify_email", False) and actor and actor.email:
        try:
            from app.services.email import send_scan_finished

            send_scan_finished(
                db,
                actor,
                project_name=project.name,
                project_id=project.id,
                scan_id=scan.id,
                status=scan.status,
                findings_count=count,
                scan_mode=scan.scan_mode or "rules_only",
            )
            db.commit()
        except Exception:
            db.rollback()


def admin_dispatch_notifications(
    db: Session,
    admin_user: User,
    *,
    category: str,
    priority: str,
    audience: str,
    user_ids: list[str] | None,
    emails: list[str] | None,
    title: str,
    body: str,
    action_url: str | None = None,
    action_label: str | None = None,
    send_email: bool = False,
) -> dict[str, Any]:
    from app.services import email_templates as templates
    from app.services.email import send_email_address

    cat = category if category in {"update", "promotion", "alert", "message"} else "update"
    prio = priority if priority in VALID_PRIORITIES else "normal"
    clean_url = sanitize_action_url(action_url)
    clean_label = (action_label or "").strip()[:64] or ("Open details" if clean_url else None)

    if audience == "selected":
        targets_map: dict[str, User] = {}
        if user_ids:
            for u in db.scalars(select(User).where(User.id.in_(user_ids), User.status == "active")).all():
                targets_map[u.id] = u
        if emails:
            norm_emails = [e.strip().lower() for e in emails if (e or "").strip()]
            if norm_emails:
                for u in db.scalars(
                    select(User).where(func.lower(User.email).in_(norm_emails), User.status == "active")
                ).all():
                    targets_map[u.id] = u
        candidates = list(targets_map.values())
    else:
        candidates = list(
            db.scalars(select(User).where(User.status == "active", User.role != "admin")).all()
        )

    recipients: list[User] = []
    skipped_opt_out = 0
    for u in candidates:
        prefs = get_user_notification_prefs(u)
        if audience == "all":
            if cat == "update" and not prefs.get("receive_admin_updates", True):
                skipped_opt_out += 1
                continue
            if cat == "promotion" and not prefs.get("receive_admin_promotions", True):
                skipped_opt_out += 1
                continue
            if cat == "alert" and not prefs.get("receive_admin_alerts", True):
                skipped_opt_out += 1
                continue
        recipients.append(u)

    batch_id = str(uuid4())
    delivered_ids: list[str] = []
    email_sent = 0
    for recipient in recipients:
        notif = create_notification(
            db,
            user_id=recipient.id,
            category=cat,
            priority=prio,
            sender=admin_user,
            title=title,
            body=body,
            action_url=clean_url,
            action_label=clean_label,
            metadata={"batch_id": batch_id, "audience": audience, "source": "admin"},
            commit=False,
            broadcast=False,
        )
        delivered_ids.append(notif.id)

        if send_email and recipient.email:
            full_cta = (
                clean_url
                if (clean_url and clean_url.startswith("http"))
                else f"{PUBLIC_APP_URL}{clean_url or '/user/notifications'}"
            )
            html_body = templates.render_layout(
                title=title,
                paragraphs=[body],
                cta_label=clean_label or "Open VERITAS",
                cta_url=full_cta,
                meta_lines=[f"Category: {cat.title()}", f"Priority: {prio.upper()}"],
            )
            send_email_address(
                db,
                to_email=recipient.email,
                template=f"admin_{cat}",
                subject=f"[{cat.upper()}] {title[:120]} · VERITAS",
                html=html_body,
                user_id=recipient.id,
            )
            email_sent += 1

    db.commit()

    # Broadcast created events after commit so WS readers fetch committed rows immediately.
    if recipients:
        all_rows = list(db.scalars(select(AppNotification).where(AppNotification.id.in_(delivered_ids))).all())
        for r in all_rows:
            unread = _unread_count(db, r.user_id)
            workspace_broadcaster.broadcast_to_users(
                {r.user_id},
                {
                    "type": "notification_created",
                    "notification": public_notification(r, sender=admin_user),
                    "unread_count": unread,
                },
            )

    log_action(
        "ADMIN_NOTIFY",
        f"dispatch_{cat}",
        actor=admin_user.email,
        target=audience,
        status=200,
        extra={"batch_id": batch_id, "delivered": len(delivered_ids), "skipped_opt_out": skipped_opt_out},
    )

    return {
        "batch_id": batch_id,
        "category": cat,
        "priority": prio,
        "audience": audience,
        "delivered_count": len(delivered_ids),
        "skipped_opt_out": skipped_opt_out,
        "email_queued_count": email_sent,
        "created_at": to_iso_utc(utcnow()),
    }


def list_admin_notification_history(db: Session, *, limit: int = 40) -> list[dict[str, Any]]:
    rows = list(
        db.scalars(
            select(AppNotification)
            .where(AppNotification.sender_user_id.isnot(None), AppNotification.category.in_(("update", "promotion", "alert", "message")))
            .order_by(AppNotification.created_at.desc())
            .limit(400)
        ).all()
    )
    grouped: dict[str, dict[str, Any]] = {}
    sender_ids = {r.sender_user_id for r in rows if r.sender_user_id}
    senders = {u.id: u for u in db.scalars(select(User).where(User.id.in_(sender_ids))).all()} if sender_ids else {}

    for r in rows:
        meta: dict[str, Any] = {}
        try:
            meta = json.loads(r.metadata_json or "{}") if r.metadata_json else {}
        except Exception:
            meta = {}
        key = str(meta.get("batch_id") or r.id)
        if key not in grouped:
            grouped[key] = {
                "batch_id": key,
                "title": r.title,
                "body": r.body,
                "category": r.category,
                "priority": r.priority,
                "audience": meta.get("audience") or "selected",
                "action_url": r.action_url,
                "sender": _sender_payload(senders.get(r.sender_user_id or "")),
                "recipient_count": 0,
                "read_count": 0,
                "created_at": to_iso_utc(ensure_utc(r.created_at)) if r.created_at else None,
            }
        grouped[key]["recipient_count"] += 1
        if r.read_at is not None:
            grouped[key]["read_count"] += 1

    return list(grouped.values())[:limit]
