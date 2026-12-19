"""Append-only Projects, Normalized Config/Branch Sets, Team Memberships & Notifications repository."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.time import ensure_utc, utcnow
from app.models.workspace_v2 import (
    NotificationHub,
    NotificationStatusHistory,
    ProjectConfigVersion,
    ProjectHub,
    ProjectMembershipHistory,
    ProjectMembershipHub,
    ProjectMonitoredBranch,
    ProjectPathExclude,
    ProjectRepoLinkVersion,
    ProjectScanEngine,
    RawPayloadBlob,
)
from app.services.engines import ALL_ENGINES
from app.services.state_history import append_state_history
from app.services.store_common import (
    MemberView,
    NotificationView,
    ProjectView,
    ensure_blob,
    next_version,
)


def _normalize_list(items: list[str] | None, *, fallback: list[str] | None = None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items or []:
        c = str(raw or "").strip()
        if c and c not in seen:
            seen.add(c)
            out.append(c)
    if not out and fallback:
        return list(fallback)
    return out


def _hydrate_project(db: Session, row: Any) -> ProjectView:
    pid = row["id"]
    cfg_ver = int(row["config_version_seq"])
    link_ver = row["repo_link_version_seq"]

    engines = list(
        db.scalars(
            select(ProjectScanEngine.engine_name)
            .where(
                ProjectScanEngine.project_id == pid,
                ProjectScanEngine.config_version_seq == cfg_ver,
            )
            .order_by(ProjectScanEngine.engine_name.asc())
        ).all()
    )
    if not engines:
        engines = list(ALL_ENGINES)

    excludes = list(
        db.scalars(
            select(ProjectPathExclude.glob_pattern)
            .where(
                ProjectPathExclude.project_id == pid,
                ProjectPathExclude.config_version_seq == cfg_ver,
            )
        ).all()
    )
    branches: list[str] = []
    if link_ver is not None and row["github_repo_id"] is not None:
        branches = list(
            db.scalars(
                select(ProjectMonitoredBranch.branch_name)
                .where(
                    ProjectMonitoredBranch.project_id == pid,
                    ProjectMonitoredBranch.link_version_seq == int(link_ver),
                )
            ).all()
        )
    elif link_ver is not None:
        branches = list(
            db.scalars(
                select(ProjectMonitoredBranch.branch_name)
                .where(
                    ProjectMonitoredBranch.project_id == pid,
                    ProjectMonitoredBranch.link_version_seq == int(link_ver),
                )
            ).all()
        )
    if not branches:
        fb = row["auto_scan_branch"] or row["github_default_branch"]
        if fb:
            branches = [str(fb)]

    return ProjectView(
        id=pid,
        owner_user_id=row["owner_user_id"],
        name=row["name"],
        description=row["description"] or "",
        github_repo_id=row["github_repo_id"],
        github_repo_full_name=row["github_repo_full_name"],
        github_default_branch=row["github_default_branch"],
        github_html_url=row["github_html_url"],
        security_level=row["security_level"],
        base_url=row["base_url"],
        criticality=row["criticality"],
        notify_email_default=bool(row["notify_email_default"]),
        notify_in_app_default=bool(row["notify_in_app_default"]),
        auto_scan_on_push=bool(row["auto_scan_on_push"]),
        auto_scan_branch=row["auto_scan_branch"],
        github_webhook_id=row["github_webhook_id"],
        github_webhook_secret=row["github_webhook_secret"],
        sla_critical_days=int(row["sla_critical_days"] or 7),
        sla_high_days=int(row["sla_high_days"] or 14),
        sla_medium_days=int(row["sla_medium_days"] or 30),
        sla_low_days=int(row["sla_low_days"] or 90),
        require_suppression_approval=bool(row["require_suppression_approval"]),
        allow_developer_scans=bool(row["allow_developer_scans"]),
        scan_mode=row["scan_mode"],
        scan_scope=row["scan_scope"],
        fail_severity=row["fail_severity"],
        monitored_branches=branches,
        engines=engines,
        path_excludes=excludes,
        config_version_seq=cfg_ver,
        repo_link_version_seq=int(link_ver) if link_ver is not None else None,
        created_at=ensure_utc(row["created_at"]) or utcnow(),
        updated_at=ensure_utc(row["updated_at"]) or utcnow(),
    )


def get_project(db: Session, project_id: str) -> ProjectView | None:
    row = db.execute(
        text("SELECT * FROM v_projects_current WHERE id = :pid"),
        {"pid": project_id},
    ).mappings().first()
    return _hydrate_project(db, row) if row else None


def list_projects(db: Session, *, owner_user_id: str | None = None, ids: list[str] | None = None) -> list[ProjectView]:
    sql = "SELECT * FROM v_projects_current WHERE 1=1"
    params: dict[str, Any] = {}
    if owner_user_id:
        sql += " AND owner_user_id = :oid"
        params["oid"] = owner_user_id
    if ids is not None:
        if not ids:
            return []
        placeholders = ", ".join(f":p_{i}" for i in range(len(ids)))
        for i, pid in enumerate(ids):
            params[f"p_{i}"] = pid
        sql += f" AND id IN ({placeholders})"
    sql += " ORDER BY created_at DESC"
    rows = db.execute(text(sql), params).mappings().all()
    return [_hydrate_project(db, r) for r in rows]


def find_projects_for_webhook_repo(
    db: Session,
    repo_id: int,
    *,
    include_inactive_push: bool = False,
) -> list[ProjectView]:
    sql = "SELECT * FROM v_projects_current WHERE github_repo_id = :rid"
    params: dict[str, Any] = {"rid": int(repo_id)}
    if not include_inactive_push:
        sql += " AND auto_scan_on_push = :t"
        params["t"] = True
    sql += " ORDER BY created_at DESC"
    rows = db.execute(text(sql), params).mappings().all()
    return [_hydrate_project(db, r) for r in rows]


def create_project(
    db: Session,
    *,
    owner_user_id: str,
    name: str,
    description: str = "",
    security_level: str = "strict",
    criticality: str = "medium",
    base_url: str | None = None,
    notify_email_default: bool = True,
    notify_in_app_default: bool = True,
    sla_critical_days: int = 7,
    sla_high_days: int = 14,
    sla_medium_days: int = 30,
    sla_low_days: int = 90,
    require_suppression_approval: bool = False,
    allow_developer_scans: bool = False,
    scan_mode: str = "rules_plus_ai",
    scan_scope: str = "full",
    fail_severity: str = "off",
    engines: list[str] | None = None,
    path_excludes: list[str] | None = None,
    github_repo_id: int | None = None,
    github_repo_full_name: str | None = None,
    github_default_branch: str | None = None,
    github_html_url: str | None = None,
    auto_scan_on_push: bool = False,
    auto_scan_branch: str | None = None,
    monitored_branches: list[str] | None = None,
    github_webhook_id: int | None = None,
    github_webhook_secret: str | None = None,
    project_id: str | None = None,
    commit: bool = True,
) -> ProjectView:
    now = utcnow()
    pid = project_id or str(uuid4())
    db.add(ProjectHub(id=pid, owner_user_id=owner_user_id, created_at=now))
    db.flush()

    db.add(
        ProjectConfigVersion(
            project_id=pid,
            version_seq=1,
            name=name.strip()[:120],
            description=(description or "").strip(),
            security_level=security_level,
            criticality=criticality,
            base_url=base_url,
            notify_email_default=bool(notify_email_default),
            notify_in_app_default=bool(notify_in_app_default),
            sla_critical_days=int(sla_critical_days),
            sla_high_days=int(sla_high_days),
            sla_medium_days=int(sla_medium_days),
            sla_low_days=int(sla_low_days),
            require_suppression_approval=bool(require_suppression_approval),
            allow_developer_scans=bool(allow_developer_scans),
            scan_mode=scan_mode,
            scan_scope=scan_scope,
            fail_severity=fail_severity,
            is_tombstone=False,
            reason="project_created",
            actor_user_id=owner_user_id,
            recorded_at=now,
        )
    )
    for eng in _normalize_list(engines, fallback=list(ALL_ENGINES)):
        db.add(ProjectScanEngine(project_id=pid, config_version_seq=1, engine_name=eng[:48], recorded_at=now))
    for ex in _normalize_list(path_excludes):
        db.add(ProjectPathExclude(project_id=pid, config_version_seq=1, glob_pattern=ex[:128], recorded_at=now))

    branches = _normalize_list(
        monitored_branches,
        fallback=[auto_scan_branch or github_default_branch] if (auto_scan_branch or github_default_branch) else [],
    )
    primary_b = (auto_scan_branch or "").strip() or (branches[0] if branches else github_default_branch)
    db.add(
        ProjectRepoLinkVersion(
            project_id=pid,
            version_seq=1,
            github_repo_id=github_repo_id,
            github_repo_full_name=github_repo_full_name,
            github_default_branch=github_default_branch,
            github_html_url=github_html_url,
            auto_scan_on_push=bool(auto_scan_on_push),
            auto_scan_branch=primary_b,
            github_webhook_id=github_webhook_id,
            github_webhook_secret=github_webhook_secret,
            is_unlinked=(github_repo_id is None and github_repo_full_name is None and not branches),
            actor_user_id=owner_user_id,
            recorded_at=now,
        )
    )
    for b in branches[:25]:
        db.add(ProjectMonitoredBranch(project_id=pid, link_version_seq=1, branch_name=b[:128], recorded_at=now))

    append_state_history(
        db,
        entity_type="project",
        entity_id=pid,
        version_seq=1,
        prev_status=None,
        next_status="active",
        changed_fields={"name": name.strip(), "github_repo_full_name": github_repo_full_name},
        reason="project_created",
        actor_user_id=owner_user_id,
        actor_role="owner",
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    created = get_project(db, pid)
    assert created is not None
    return created


def append_project_config(
    db: Session,
    project_id: str,
    *,
    actor_user_id: str,
    name: str | None = None,
    description: str | None = None,
    security_level: str | None = None,
    criticality: str | None = None,
    base_url: str | None = None,
    clear_base_url: bool = False,
    notify_email_default: bool | None = None,
    notify_in_app_default: bool | None = None,
    sla_critical_days: int | None = None,
    sla_high_days: int | None = None,
    sla_medium_days: int | None = None,
    sla_low_days: int | None = None,
    require_suppression_approval: bool | None = None,
    allow_developer_scans: bool | None = None,
    scan_mode: str | None = None,
    scan_scope: str | None = None,
    fail_severity: str | None = None,
    engines: list[str] | None = None,
    path_excludes: list[str] | None = None,
    is_tombstone: bool = False,
    reason: str | None = "project_config_updated",
    commit: bool = True,
) -> ProjectView | None:
    cur = get_project(db, project_id)
    if not cur:
        return None
    seq = next_version(db, ProjectConfigVersion.version_seq, ProjectConfigVersion.project_id, project_id)
    now = utcnow()
    next_base = None if clear_base_url else (base_url if base_url is not None else cur.base_url)
    cfg = ProjectConfigVersion(
        project_id=project_id,
        version_seq=seq,
        name=(name.strip()[:120] if name is not None else cur.name),
        description=(description.strip() if description is not None else cur.description),
        security_level=security_level if security_level is not None else cur.security_level,
        criticality=criticality if criticality is not None else cur.criticality,
        base_url=next_base,
        notify_email_default=cur.notify_email_default if notify_email_default is None else bool(notify_email_default),
        notify_in_app_default=cur.notify_in_app_default if notify_in_app_default is None else bool(notify_in_app_default),
        sla_critical_days=cur.sla_critical_days if sla_critical_days is None else int(sla_critical_days),
        sla_high_days=cur.sla_high_days if sla_high_days is None else int(sla_high_days),
        sla_medium_days=cur.sla_medium_days if sla_medium_days is None else int(sla_medium_days),
        sla_low_days=cur.sla_low_days if sla_low_days is None else int(sla_low_days),
        require_suppression_approval=(
            cur.require_suppression_approval
            if require_suppression_approval is None
            else bool(require_suppression_approval)
        ),
        allow_developer_scans=(
            cur.allow_developer_scans if allow_developer_scans is None else bool(allow_developer_scans)
        ),
        scan_mode=scan_mode if scan_mode is not None else cur.scan_mode,
        scan_scope=scan_scope if scan_scope is not None else cur.scan_scope,
        fail_severity=fail_severity if fail_severity is not None else cur.fail_severity,
        is_tombstone=bool(is_tombstone),
        reason=reason,
        actor_user_id=actor_user_id,
        recorded_at=now,
    )
    db.add(cfg)

    for eng in _normalize_list(engines, fallback=cur.engines):
        db.add(ProjectScanEngine(project_id=project_id, config_version_seq=seq, engine_name=eng[:48], recorded_at=now))
    ex_list = cur.path_excludes if path_excludes is None else _normalize_list(path_excludes)
    for ex in ex_list:
        db.add(ProjectPathExclude(project_id=project_id, config_version_seq=seq, glob_pattern=ex[:128], recorded_at=now))

    append_state_history(
        db,
        entity_type="project",
        entity_id=project_id,
        version_seq=seq,
        prev_status="active",
        next_status="deleted" if is_tombstone else "active",
        changed_fields={
            "name": cfg.name,
            "allow_developer_scans": cfg.allow_developer_scans,
            "require_suppression_approval": cfg.require_suppression_approval,
        },
        reason=reason,
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return None if is_tombstone else get_project(db, project_id)


def append_project_repo_link(
    db: Session,
    project_id: str,
    *,
    actor_user_id: str,
    github_repo_id: int | None = None,
    github_repo_full_name: str | None = None,
    github_default_branch: str | None = None,
    github_html_url: str | None = None,
    auto_scan_on_push: bool | None = None,
    auto_scan_branch: str | None = None,
    monitored_branches: list[str] | None = None,
    github_webhook_id: int | None = None,
    github_webhook_secret: str | None = None,
    clear_webhook: bool = False,
    is_unlinked: bool = False,
    reason: str = "project_repo_updated",
    commit: bool = True,
) -> ProjectView:
    cur = get_project(db, project_id)
    if not cur:
        raise ValueError("Project not found")
    seq = next_version(db, ProjectRepoLinkVersion.version_seq, ProjectRepoLinkVersion.project_id, project_id)
    now = utcnow()
    if is_unlinked:
        next_id = None
        next_name = None
        next_def = None
        next_url = None
        next_auto = False
        next_branch = None
        next_hook_id = None
        next_hook_secret = None
        next_branches: list[str] = []
    else:
        next_id = github_repo_id if github_repo_id is not None else cur.github_repo_id
        next_name = github_repo_full_name if github_repo_full_name is not None else cur.github_repo_full_name
        next_def = github_default_branch if github_default_branch is not None else cur.github_default_branch
        next_url = github_html_url if github_html_url is not None else cur.github_html_url
        next_auto = cur.auto_scan_on_push if auto_scan_on_push is None else bool(auto_scan_on_push)
        next_branch = auto_scan_branch if auto_scan_branch is not None else (cur.auto_scan_branch or next_def)
        next_hook_id = None if clear_webhook else (github_webhook_id if github_webhook_id is not None else cur.github_webhook_id)
        next_hook_secret = (
            None
            if clear_webhook
            else (github_webhook_secret if github_webhook_secret is not None else cur.github_webhook_secret)
        )
        next_branches = (
            _normalize_list(monitored_branches, fallback=[next_branch] if next_branch else [])
            if monitored_branches is not None
            else cur.monitored_branches
        )

    db.add(
        ProjectRepoLinkVersion(
            project_id=project_id,
            version_seq=seq,
            github_repo_id=next_id,
            github_repo_full_name=next_name,
            github_default_branch=next_def,
            github_html_url=next_url,
            auto_scan_on_push=next_auto,
            auto_scan_branch=next_branch,
            github_webhook_id=next_hook_id,
            github_webhook_secret=next_hook_secret,
            is_unlinked=bool(is_unlinked),
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )
    for b in next_branches[:25]:
        db.add(ProjectMonitoredBranch(project_id=project_id, link_version_seq=seq, branch_name=b[:128], recorded_at=now))

    append_state_history(
        db,
        entity_type="project_repo",
        entity_id=project_id,
        version_seq=seq,
        prev_status=cur.github_repo_full_name or "unlinked",
        next_status="unlinked" if is_unlinked else (next_name or "unlinked"),
        changed_fields={"auto_scan_on_push": next_auto, "monitored_branches": next_branches},
        reason=reason,
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_project(db, project_id)  # type: ignore[return-value]


# ============================================================================
# Project Memberships & Invitations (Append-Only)
# ============================================================================


def _row_to_member(r: Any) -> MemberView:
    return MemberView(
        id=r["id"],
        project_id=r["project_id"],
        user_id=r["user_id"],
        role=r["role"],
        invite_status=r["invite_status"],
        added_by_user_id=r["added_by_user_id"],
        invited_at=ensure_utc(r["invited_at"]) if r["invited_at"] else None,
        responded_at=ensure_utc(r["responded_at"]) if r["responded_at"] else None,
        created_at=ensure_utc(r["created_at"]) or utcnow(),
    )


def get_project_member(db: Session, project_id: str, user_id: str) -> MemberView | None:
    row = db.execute(
        text("SELECT * FROM v_project_members_current WHERE project_id = :pid AND user_id = :uid"),
        {"pid": project_id, "uid": user_id},
    ).mappings().first()
    return _row_to_member(row) if row else None


def list_project_members(db: Session, project_id: str) -> list[MemberView]:
    rows = db.execute(
        text("SELECT * FROM v_project_members_current WHERE project_id = :pid ORDER BY created_at ASC"),
        {"pid": project_id},
    ).mappings().all()
    return [_row_to_member(r) for r in rows]


def list_user_accepted_project_ids(db: Session, user_id: str) -> list[str]:
    rows = db.execute(
        text(
            "SELECT project_id FROM v_project_members_current "
            "WHERE user_id = :uid AND invite_status = 'accepted'"
        ),
        {"uid": user_id},
    ).scalars().all()
    return list(rows)


def list_user_pending_memberships(db: Session, user_id: str) -> list[MemberView]:
    rows = db.execute(
        text(
            "SELECT * FROM v_project_members_current "
            "WHERE user_id = :uid AND invite_status = 'pending' ORDER BY invited_at DESC"
        ),
        {"uid": user_id},
    ).mappings().all()
    return [_row_to_member(r) for r in rows]


def list_user_invite_statuses(db: Session, user_id: str) -> dict[str, str]:
    rows = db.execute(
        text(
            "SELECT project_id, invite_status FROM v_project_members_current "
            "WHERE user_id = :uid"
        ),
        {"uid": user_id},
    ).mappings().all()
    return {str(r["project_id"]): str(r["invite_status"]) for r in rows}


def upsert_project_membership(
    db: Session,
    *,
    project_id: str,
    user_id: str,
    role: str,
    invite_status: str,
    actor_user_id: str,
    invited_at: datetime | None = None,
    responded_at: datetime | None = None,
    is_removed: bool = False,
    reason: str | None = None,
    commit: bool = True,
) -> MemberView | None:
    hub = db.scalar(
        select(ProjectMembershipHub).where(
            ProjectMembershipHub.project_id == project_id,
            ProjectMembershipHub.user_id == user_id,
        )
    )
    now = utcnow()
    if hub is None:
        hub = ProjectMembershipHub(project_id=project_id, user_id=user_id, created_at=now)
        db.add(hub)
        db.flush()

    prev = get_project_member(db, project_id, user_id)
    seq = next_version(db, ProjectMembershipHistory.version_seq, ProjectMembershipHistory.membership_id, hub.id)
    db.add(
        ProjectMembershipHistory(
            membership_id=hub.id,
            project_id=project_id,
            user_id=user_id,
            version_seq=seq,
            role=role,
            invite_status=invite_status,
            is_removed=bool(is_removed),
            invited_at=invited_at if invited_at is not None else (prev.invited_at if prev else now),
            responded_at=responded_at,
            reason=reason,
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="project_member",
        entity_id=f"{project_id}:{user_id}",
        version_seq=seq,
        prev_status=f"{prev.role}:{prev.invite_status}" if prev else None,
        next_status="removed" if is_removed else f"{role}:{invite_status}",
        changed_fields={"project_id": project_id, "user_id": user_id, "role": role, "invite_status": invite_status},
        reason=reason,
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return None if is_removed else get_project_member(db, project_id, user_id)


# ============================================================================
# Notifications Ledger (Append-Only Status Events)
# ============================================================================


def _notif_row_to_view(db: Session, r: Any) -> NotificationView:
    meta: dict[str, Any] = {}
    if r["metadata_blob_sha256"]:
        blob = db.get(RawPayloadBlob, r["metadata_blob_sha256"])
        if blob and isinstance(blob.payload_json, dict):
            meta = blob.payload_json
    return NotificationView(
        id=r["id"],
        user_id=r["user_id"],
        scan_id=r["scan_id"],
        project_id=r["project_id"],
        sender_user_id=r["sender_user_id"],
        category=r["category"],
        priority=r["priority"],
        title=r["title"],
        body=r["body"] or "",
        action_url=r["action_url"],
        action_label=r["action_label"],
        metadata=meta,
        read_at=ensure_utc(r["recorded_at"]) if r["state"] == "read" else None,
        archived_at=ensure_utc(r["recorded_at"]) if r["state"] == "archived" else None,
        created_at=ensure_utc(r["created_at"]) or utcnow(),
    )


def create_notification_row(
    db: Session,
    *,
    user_id: str,
    category: str,
    priority: str,
    title: str,
    body: str,
    scan_id: str | None = None,
    project_id: str | None = None,
    sender_user_id: str | None = None,
    action_url: str | None = None,
    action_label: str | None = None,
    metadata: dict[str, Any] | None = None,
    commit: bool = True,
) -> NotificationView:
    now = utcnow()
    blob = ensure_blob(db, metadata) if metadata else None
    hub = NotificationHub(
        user_id=user_id,
        scan_id=scan_id,
        project_id=project_id,
        sender_user_id=sender_user_id,
        category=category,
        priority=priority,
        title=title[:256],
        body=body or "",
        action_url=action_url,
        action_label=action_label[:64] if action_label else None,
        metadata_blob_sha256=blob.sha256_hash if blob else None,
        created_at=now,
    )
    db.add(hub)
    db.flush()
    db.add(
        NotificationStatusHistory(
            notification_id=hub.id,
            version_seq=1,
            state="unread",
            actor_user_id=sender_user_id or user_id,
            recorded_at=now,
        )
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return NotificationView(
        id=hub.id,
        user_id=user_id,
        scan_id=scan_id,
        project_id=project_id,
        sender_user_id=sender_user_id,
        category=category,
        priority=priority,
        title=hub.title,
        body=hub.body,
        action_url=hub.action_url,
        action_label=hub.action_label,
        metadata=metadata or {},
        read_at=None,
        archived_at=None,
        created_at=now,
    )


def get_notification(db: Session, notification_id: str) -> NotificationView | None:
    row = db.execute(
        text("SELECT * FROM v_notifications_current WHERE id = :nid"),
        {"nid": notification_id},
    ).mappings().first()
    if not row:
        return None
    meta: dict[str, Any] = {}
    if row["metadata_blob_sha256"]:
        blob = db.get(RawPayloadBlob, row["metadata_blob_sha256"])
        if blob and isinstance(blob.payload_json, dict):
            meta = blob.payload_json
    st_ts = ensure_utc(row["state_recorded_at"]) if row["state_recorded_at"] else None
    return NotificationView(
        id=row["id"],
        user_id=row["user_id"],
        scan_id=row["scan_id"],
        project_id=row["project_id"],
        sender_user_id=row["sender_user_id"],
        category=row["category"],
        priority=row["priority"],
        title=row["title"],
        body=row["body"] or "",
        action_url=row["action_url"],
        action_label=row["action_label"],
        metadata=meta,
        read_at=st_ts if row["state"] == "read" else None,
        archived_at=st_ts if row["state"] == "archived" else None,
        created_at=ensure_utc(row["created_at"]) or utcnow(),
    )


def list_user_notifications_page(
    db: Session,
    user_id: str,
    *,
    category: str | None = None,
    unread_only: bool = False,
    search: str | None = None,
    limit: int = 80,
    offset: int = 0,
) -> tuple[list[NotificationView], int, dict[str, int], int]:
    rows = db.execute(
        text(
            "SELECT vn.*, "
            "  (SELECT recorded_at FROM notification_status_history h "
            "   WHERE h.notification_id = vn.id AND h.state = 'read' "
            "   ORDER BY h.version_seq DESC LIMIT 1) AS read_ts "
            "FROM v_notifications_current vn "
            "WHERE vn.user_id = :uid AND vn.state <> 'archived' "
            "ORDER BY vn.created_at DESC, vn.id DESC"
        ),
        {"uid": user_id},
    ).mappings().all()

    q = (search or "").strip().lower()
    unread_count = 0
    cat_counts: dict[str, int] = {}
    matched: list[Any] = []
    for r in rows:
        is_read = r["state"] == "read"
        if not is_read:
            unread_count += 1
        cat = r["category"] or "scan"
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        if category and cat != category:
            continue
        if unread_only and is_read:
            continue
        if q:
            hay = f"{r['title'] or ''} {r['body'] or ''}".lower()
            if q not in hay:
                continue
        matched.append(r)

    filtered_total = len(matched)
    start = max(0, int(offset))
    page_rows = matched[start : start + max(1, int(limit))]

    views: list[NotificationView] = []
    for r in page_rows:
        cat = r["category"] or "scan"
        meta: dict[str, Any] = {}
        if r["metadata_blob_sha256"]:
            blob = db.get(RawPayloadBlob, r["metadata_blob_sha256"])
            if blob and isinstance(blob.payload_json, dict):
                meta = blob.payload_json
        views.append(
            NotificationView(
                id=r["id"],
                user_id=r["user_id"],
                scan_id=r["scan_id"],
                project_id=r["project_id"],
                sender_user_id=r["sender_user_id"],
                category=cat,
                priority=r["priority"],
                title=r["title"],
                body=r["body"] or "",
                action_url=r["action_url"],
                action_label=r["action_label"],
                metadata=meta,
                read_at=ensure_utc(r["read_ts"]) if r["read_ts"] else None,
                archived_at=None,
                created_at=ensure_utc(r["created_at"]) or utcnow(),
            )
        )
    return views, unread_count, cat_counts, filtered_total


def list_user_notifications_rows(
    db: Session,
    user_id: str,
    *,
    category: str | None = None,
    unread_only: bool = False,
    limit: int = 80,
) -> tuple[list[NotificationView], int, dict[str, int]]:
    views, unread_count, cat_counts, _ = list_user_notifications_page(
        db,
        user_id,
        category=category,
        unread_only=unread_only,
        limit=limit,
        offset=0,
    )
    return views, unread_count, cat_counts


def unread_notification_count(db: Session, user_id: str) -> int:
    val = db.execute(
        text("SELECT COUNT(*) FROM v_notifications_current WHERE user_id = :uid AND state = 'unread'"),
        {"uid": user_id},
    ).scalar()
    return int(val or 0)


def transition_notification_state(
    db: Session,
    notification_id: str,
    user_id: str,
    *,
    next_state: str,
    commit: bool = True,
) -> NotificationView | None:
    row = db.execute(
        text("SELECT * FROM v_notifications_current WHERE id = :nid AND user_id = :uid AND state <> 'archived'"),
        {"nid": notification_id, "uid": user_id},
    ).mappings().first()
    if not row:
        return None
    if row["state"] != next_state:
        seq = next_version(
            db, NotificationStatusHistory.version_seq, NotificationStatusHistory.notification_id, notification_id
        )
        db.add(
            NotificationStatusHistory(
                notification_id=notification_id,
                version_seq=seq,
                state=next_state,
                actor_user_id=user_id,
                recorded_at=utcnow(),
            )
        )
        if commit:
            db.commit()
        else:
            db.flush()
    views, _, _ = list_user_notifications_rows(db, user_id, limit=300)
    for v in views:
        if v.id == notification_id:
            return v
    return None


def mark_all_notifications_read_v2(db: Session, user_id: str) -> int:
    ids = list(
        db.execute(
            text("SELECT id FROM v_notifications_current WHERE user_id = :uid AND state = 'unread'"),
            {"uid": user_id},
        ).scalars().all()
    )
    now = utcnow()
    for nid in ids:
        seq = next_version(db, NotificationStatusHistory.version_seq, NotificationStatusHistory.notification_id, nid)
        db.add(
            NotificationStatusHistory(
                notification_id=nid,
                version_seq=seq,
                state="read",
                actor_user_id=user_id,
                recorded_at=now,
            )
        )
    if ids:
        db.commit()
    return len(ids)
