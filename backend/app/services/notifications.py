from __future__ import annotations

import json
import logging
from typing import Any
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import PUBLIC_APP_URL
from app.core.logging import log_action
from app.core.time import ensure_utc, to_iso_utc, utcnow
from app.models.workspace_v2 import RawPayloadBlob
from app.services.store_common import NotificationView
from app.services.store_identity import (
    get_user_by_id,
    get_user_notification_prefs as _load_user_prefs_v2,
    list_users as list_users_v2,
    update_user_notification_rules,
)
from app.services.store_projects import (
    create_notification_row,
    list_project_members,
    list_user_invite_statuses,
    list_user_notifications_page,
    mark_all_notifications_read_v2,
    transition_notification_state,
    unread_notification_count,
)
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
    text_val = (raw or "").strip()
    if not text_val:
        return None
    if text_val.startswith("/") and not text_val.startswith("//"):
        return text_val[:512]
    origin = (PUBLIC_APP_URL or "").strip().rstrip("/")
    if origin and (text_val == origin or text_val.startswith(f"{origin}/")):
        rel = text_val[len(origin) :] or "/"
        if rel.startswith("/") and not rel.startswith("//"):
            return rel[:512]
    return None


def get_user_notification_prefs(db_or_user: Any, user: Any = None) -> dict[str, bool]:
    """Read 1NF notification preferences, preserving single-arg and (db, user) calls."""
    if user is None:
        target = db_or_user
        cached = getattr(target, "notification_prefs", None)
        if isinstance(cached, dict) and cached:
            merged = dict(DEFAULT_NOTIFICATION_PREFS)
            for k in DEFAULT_NOTIFICATION_PREFS:
                if k in cached:
                    merged[k] = bool(cached[k])
            return merged
        raw = getattr(target, "notification_prefs_json", None)
        merged = dict(DEFAULT_NOTIFICATION_PREFS)
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    for k in DEFAULT_NOTIFICATION_PREFS:
                        if k in parsed:
                            merged[k] = bool(parsed[k])
            except Exception:
                return merged
        return merged
    return _load_user_prefs_v2(db_or_user, user.id)


def update_user_notification_prefs(db: Session, user: Any, updates: dict[str, bool | None]) -> dict[str, bool]:
    return update_user_notification_rules(db, user.id, updates, actor_user_id=user.id, commit=True)


def _unread_count(db: Session, user_id: str) -> int:
    return unread_notification_count(db, user_id)


def _sender_payload(sender: Any | None) -> dict[str, Any] | None:
    if not sender:
        return None
    return {
        "id": sender.id,
        "display_name": sender.display_name,
        "username": getattr(sender, "username", None),
        "avatar": getattr(sender, "avatar", "slate") or "slate",
        "role": sender.role,
    }


def public_notification(row: NotificationView | Any, sender: Any | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if isinstance(getattr(row, "metadata", None), dict):
        meta = dict(row.metadata)
    elif getattr(row, "metadata_json", None):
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
    sender: Any | None = None,
    sender_user_id: str | None = None,
    project_id: str | None = None,
    scan_id: str | None = None,
    action_url: str | None = None,
    action_label: str | None = None,
    metadata: dict[str, Any] | None = None,
    commit: bool = True,
    broadcast: bool = True,
) -> NotificationView:
    cat = category if category in VALID_CATEGORIES else "scan"
    prio = priority if priority in VALID_PRIORITIES else "normal"
    view = create_notification_row(
        db,
        user_id=user_id,
        category=cat,
        priority=prio,
        title=title[:256],
        body=body[:4000],
        scan_id=scan_id,
        project_id=project_id,
        sender_user_id=sender.id if sender else sender_user_id,
        action_url=sanitize_action_url(action_url),
        action_label=(action_label or "").strip()[:64] or None,
        metadata=metadata,
        commit=commit,
    )
    if broadcast:
        unread = _unread_count(db, user_id)
        workspace_broadcaster.broadcast_to_users(
            {user_id},
            {
                "type": "notification_created",
                "notification": public_notification(view, sender=sender),
                "unread_count": unread,
            },
        )
    return view


def _load_users_map(db: Session, user_ids: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for uid in user_ids:
        u = get_user_by_id(db, uid)
        if u:
            out[uid] = u
    return out


def list_user_notifications(
    db: Session,
    user: Any,
    *,
    category: str | None = None,
    unread_only: bool = False,
    search: str | None = None,
    limit: int = 80,
    offset: int = 0,
) -> dict[str, Any]:
    limit = min(max(limit, 1), 200)
    offset = max(offset, 0)
    views, unread_total, raw_counts, filtered_total = list_user_notifications_page(
        db,
        user.id,
        category=None if category == "all" else category,
        unread_only=unread_only,
        search=search,
        limit=limit,
        offset=offset,
    )
    category_counts: dict[str, int] = {k: int(raw_counts.get(k, 0)) for k in VALID_CATEGORIES}
    sender_ids = {r.sender_user_id for r in views if r.sender_user_id}
    senders = _load_users_map(db, sender_ids) if sender_ids else {}
    has_invites = any(getattr(r, "category", "") == "team_invite" for r in views)
    live_invite_statuses = list_user_invite_statuses(db, user.id) if has_invites else {}

    serialized: list[dict[str, Any]] = []
    for r in views:
        payload = public_notification(r, senders.get(r.sender_user_id or ""))
        if payload.get("category") == "team_invite":
            meta = dict(payload.get("metadata") or {})
            pid = str(payload.get("project_id") or meta.get("project_id") or "")
            if pid:
                live_status = live_invite_statuses.get(pid, "revoked")
                meta["invite_status"] = live_status
                payload["metadata"] = meta
                if live_status == "accepted":
                    payload["action_url"] = f"/user/projects/{pid}"
                    payload["action_label"] = "Open project"
        serialized.append(payload)

    return {
        "items": serialized,
        "unread_count": unread_total,
        "category_counts": category_counts,
        "total": sum(category_counts.values()),
        "filtered_total": filtered_total,
        "limit": limit,
        "offset": offset,
        "has_more": (offset + len(serialized)) < filtered_total,
    }


def mark_notification_read(db: Session, user: Any, notification_id: str) -> dict[str, Any] | None:
    view = transition_notification_state(db, notification_id, user.id, next_state="read", commit=True)
    if not view:
        return None
    unread = _unread_count(db, user.id)
    workspace_broadcaster.broadcast_to_users(
        {user.id},
        {"type": "notifications_unread_count", "unread_count": unread},
    )
    sender = get_user_by_id(db, view.sender_user_id) if view.sender_user_id else None
    return public_notification(view, sender=sender)


def mark_all_notifications_read(db: Session, user: Any) -> int:
    count = mark_all_notifications_read_v2(db, user.id)
    workspace_broadcaster.broadcast_to_users(
        {user.id},
        {"type": "notifications_unread_count", "unread_count": 0},
    )
    return count


def archive_notification(db: Session, user: Any, notification_id: str) -> bool:
    row = transition_notification_state(db, notification_id, user.id, next_state="archived", commit=True)
    if row is None:
        # Check if notification existed vs wasn't ours; transition returns None if not found OR archived!
        # Verify whether notification is now archived in DB for this user.
        check = db.execute(
            text("SELECT state FROM v_notifications_current WHERE id = :nid AND user_id = :uid"),
            {"nid": notification_id, "uid": user.id},
        ).scalar()
        if check != "archived":
            return False
    unread = _unread_count(db, user.id)
    workspace_broadcaster.broadcast_to_users(
        {user.id},
        {"type": "notifications_unread_count", "unread_count": unread},
    )
    return True


def _accepted_project_recipients(db: Session, project: Any, extra_user: Any | None = None) -> list[Any]:
    ids: set[str] = {project.owner_user_id}
    if extra_user:
        ids.add(extra_user.id)
    for m in list_project_members(db, project.id):
        if m.invite_status == "accepted" and m.user_id:
            ids.add(m.user_id)
    users = []
    for uid in ids:
        u = get_user_by_id(db, uid)
        if u and u.status == "active":
            users.append(u)
    return users


def notify_scan_started(db: Session, scan: Any, project: Any, triggered_by: Any | None) -> None:
    if not getattr(scan, "notify_in_app", True):
        return
    recipients = _accepted_project_recipients(db, project, triggered_by)
    ref_label = f" ({scan.ref})" if getattr(scan, "ref", None) else ""
    report_url = f"/user/projects/{project.id}/scans/{scan.id}"
    for recipient in recipients:
        prefs = get_user_notification_prefs(db, recipient)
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
    scan: Any,
    project: Any,
    actor: Any | None,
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
            prefs = get_user_notification_prefs(db, recipient)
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
    admin_user: Any,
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

    active_users = list_users_v2(db, status="active")
    if audience == "selected":
        wanted_ids = set(user_ids or [])
        wanted_emails = {e.strip().lower() for e in (emails or []) if (e or "").strip()}
        candidates = [
            u
            for u in active_users
            if (u.id in wanted_ids) or (u.email.lower() in wanted_emails)
        ]
    else:
        candidates = [u for u in active_users if u.role != "admin"]

    recipients: list[Any] = []
    skipped_opt_out = 0
    for u in candidates:
        prefs = get_user_notification_prefs(db, u)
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
    created_views: list[NotificationView] = []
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
        created_views.append(notif)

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

    for view in created_views:
        unread = _unread_count(db, view.user_id)
        workspace_broadcaster.broadcast_to_users(
            {view.user_id},
            {
                "type": "notification_created",
                "notification": public_notification(view, sender=admin_user),
                "unread_count": unread,
            },
        )

    log_action(
        "ADMIN_NOTIFY",
        f"dispatch_{cat}",
        actor=admin_user.email,
        target=audience,
        status=200,
        extra={"batch_id": batch_id, "delivered": len(created_views), "skipped_opt_out": skipped_opt_out},
    )

    return {
        "batch_id": batch_id,
        "category": cat,
        "priority": prio,
        "audience": audience,
        "delivered_count": len(created_views),
        "skipped_opt_out": skipped_opt_out,
        "email_queued_count": email_sent,
        "created_at": to_iso_utc(utcnow()),
    }


def list_admin_notification_history(db: Session, *, limit: int = 40) -> list[dict[str, Any]]:
    rows = db.execute(
        text(
            "SELECT * FROM v_notifications_current "
            "WHERE sender_user_id IS NOT NULL "
            "AND category IN ('update', 'promotion', 'alert', 'message') "
            "ORDER BY created_at DESC LIMIT 400"
        )
    ).mappings().all()

    grouped: dict[str, dict[str, Any]] = {}
    sender_ids = {r["sender_user_id"] for r in rows if r["sender_user_id"]}
    senders = _load_users_map(db, sender_ids) if sender_ids else {}

    for r in rows:
        meta: dict[str, Any] = {}
        if r["metadata_blob_sha256"]:
            blob = db.get(RawPayloadBlob, r["metadata_blob_sha256"])
            if blob and isinstance(blob.payload_json, dict):
                meta = blob.payload_json
        key = str(meta.get("batch_id") or r["id"])
        if key not in grouped:
            created = ensure_utc(r["created_at"]) if r["created_at"] else None
            grouped[key] = {
                "batch_id": key,
                "title": r["title"],
                "body": r["body"],
                "category": r["category"],
                "priority": r["priority"],
                "audience": meta.get("audience") or "selected",
                "action_url": r["action_url"],
                "sender": _sender_payload(senders.get(r["sender_user_id"] or "")),
                "recipient_count": 0,
                "read_count": 0,
                "created_at": to_iso_utc(created) if created else None,
            }
        grouped[key]["recipient_count"] += 1
        if r["state"] == "read":
            grouped[key]["read_count"] += 1

    return list(grouped.values())[:limit]
