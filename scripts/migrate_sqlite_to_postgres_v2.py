#!/usr/bin/env python3
"""
Zero-loss ETL migration from VERITAS v1 SQLite (`veritas.db`) to v2 Normalized
Immutable Append-Only PostgreSQL 18 schema.

Usage:
    DATABASE_URL=postgresql+psycopg://veritas_migrator:...@127.0.0.1:5432/veritas \
      python scripts/migrate_sqlite_to_postgres_v2.py \
      --source-sqlite /opt/veritas/backend/veritas.db
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.time import ensure_utc, utcnow
from app.db.ledger_ddl import (
    apply_v2_ledger_ddl,
    apply_veritas_app_role_grants,
    drop_v2_ledger_objects,
)
from app.models.base import Base
from app.models.identity_v2 import (
    AuditEvent,
    AuthSession,
    BlockedIpEvent,
    EmailDelivery,
    EmailDeliveryStatusEvent,
    GitHubConnectionVersion,
    HttpRequestEvent,
    OneTimeToken,
    SystemSettingVersion,
    UserCredentialVersion,
    UserGovernanceHistory,
    UserHub,
    UserIdentityVersion,
    UserLoginEvent,
    UserNotificationRule,
)
from app.models.workspace_v2 import (
    CveIntelVersion,
    FindingAiTriage,
    FindingCountermeasure,
    FindingEngineDetection,
    FindingOccurrence,
    FindingRemediationPr,
    FindingWorkflowHistory,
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
    ScanCommitContext,
    ScanEngineSelection,
    ScanHub,
    ScanLiveProgress,
    ScanPathExcludeSnapshot,
    ScanSbomLicenseCount,
    ScanSbomVersion,
    ScanSeverityCount,
    ScanShareVersion,
    ScanStateHistory,
    SuppressionDecision,
    VulnRuleCatalog,
)
from app.services.engines import ALL_ENGINES
from app.services.state_history import append_state_history, verify_state_history_chain


def _parse_json(raw: Any, default: Any = None) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def _dt(val: Any, fallback: datetime | None = None) -> datetime | None:
    if val is None or val == "":
        return fallback
    return ensure_utc(val) or fallback


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


class _SafeRow:
    """Dict-like SQLite row returning None for additive columns missing in older schemas."""

    def __init__(self, row: sqlite3.Row):
        self._d = {k: row[k] for k in row.keys()}

    def __getitem__(self, key: str) -> Any:
        return self._d.get(key)


def _rows(conn: sqlite3.Connection, table_name: str, order_by: str = "") -> list[_SafeRow]:
    if not _table_exists(conn, table_name):
        return []
    q = f'SELECT * FROM "{table_name}"'
    if order_by:
        q += f" ORDER BY {order_by}"
    return [_SafeRow(r) for r in conn.execute(q).fetchall()]


def _sqlite_count(conn: sqlite3.Connection, table_name: str) -> int:
    if not _table_exists(conn, table_name):
        return 0
    row = conn.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
    return int(row[0] if row else 0)


class BlobCache:
    """In-memory + DB-deduplicated content-addressable store helper."""

    def __init__(self, pg: Session):
        self.pg = pg
        self.seen: set[str] = set(pg.scalars(select(RawPayloadBlob.sha256_hash)).all())

    def ensure_json(self, payload: Any) -> str | None:
        if payload is None:
            return None
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if sha not in self.seen:
            self.pg.add(
                RawPayloadBlob(
                    sha256_hash=sha,
                    media_type="application/json",
                    payload_json=payload,
                    payload_text=None,
                    byte_size=len(canonical.encode("utf-8")),
                    created_at=utcnow(),
                )
            )
            self.pg.flush()
            self.seen.add(sha)
        return sha

    def ensure_raw_text_or_json(self, raw: str | None) -> str | None:
        if raw is None or raw == "":
            return None
        parsed = _parse_json(raw, None)
        if parsed is not None:
            return self.ensure_json(parsed)
        sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if sha not in self.seen:
            self.pg.add(
                RawPayloadBlob(
                    sha256_hash=sha,
                    media_type="text/plain",
                    payload_json=None,
                    payload_text=raw,
                    byte_size=len(raw.encode("utf-8")),
                    created_at=utcnow(),
                )
            )
            self.pg.flush()
            self.seen.add(sha)
        return sha


def migrate(sqlite_path: Path, pg: Session, *, dry_run_reset: bool = False) -> dict[str, Any]:
    src = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    src.row_factory = sqlite3.Row
    try:
        if dry_run_reset:
            bind = pg.get_bind()
            assert bind is not None
            pg.close()
            drop_v2_ledger_objects(bind)
            Base.metadata.drop_all(bind=bind)
            Base.metadata.create_all(bind=bind)
            apply_v2_ledger_ddl(bind)

        existing_users = pg.scalar(select(func.count()).select_from(UserHub)) or 0
        if existing_users > 0:
            raise RuntimeError(
                f"Target database already contains {existing_users} user(s) in users_hub. "
                "Aborting non-empty migration to protect existing immutable records."
            )

        blobs = BlobCache(pg)
        migrated_counts: dict[str, int] = {}

        # ------------------------------------------------------------------
        # 1. Users -> Hub + Identity + Credential + Governance + 1NF Prefs
        # ------------------------------------------------------------------
        users = _rows(src, "users", "created_at ASC")
        valid_user_ids: set[str] = {str(u["id"]) for u in users}
        for u in users:
            uid = str(u["id"])
            created_at = _dt(u["created_at"], utcnow())
            updated_at = _dt(u["updated_at"], created_at)
            approved_by = str(u["approved_by_user_id"]) if u["approved_by_user_id"] in valid_user_ids else None

            pg.add(UserHub(id=uid, created_at=created_at))
            pg.flush()
            pg.add(
                UserIdentityVersion(
                    user_id=uid,
                    version_seq=1,
                    email=str(u["email"]).strip().lower(),
                    username=u["username"],
                    display_name=u["display_name"] or "User",
                    avatar=u["avatar"] or "slate",
                    is_tombstone=False,
                    actor_user_id=uid,
                    recorded_at=created_at,
                )
            )
            pg.add(
                UserCredentialVersion(
                    user_id=uid,
                    version_seq=1,
                    password_hash=u["password_hash"],
                    force_password_reset=bool(u["force_password_reset"]),
                    actor_user_id=uid,
                    recorded_at=updated_at,
                )
            )
            pg.add(
                UserGovernanceHistory(
                    user_id=uid,
                    version_seq=1,
                    role=u["role"] or "user",
                    status=u["status"] or "pending_verification",
                    email_verified_at=_dt(u["email_verified_at"]),
                    approved_at=_dt(u["approved_at"]),
                    approved_by_user_id=approved_by,
                    deactivated_at=_dt(u["deactivated_at"]),
                    reason="migrated_from_v1",
                    actor_user_id=approved_by or uid,
                    recorded_at=updated_at,
                )
            )
            if u["last_login_at"]:
                pg.add(
                    UserLoginEvent(
                        user_id=uid,
                        ip_address=None,
                        user_agent="migrated_v1_last_login",
                        recorded_at=_dt(u["last_login_at"], updated_at),
                    )
                )
            prefs = _parse_json(u["notification_prefs_json"], {})
            if isinstance(prefs, dict):
                for key, enabled in prefs.items():
                    if isinstance(enabled, bool):
                        pg.add(
                            UserNotificationRule(
                                user_id=uid,
                                rule_key=str(key)[:64],
                                version_seq=1,
                                enabled=enabled,
                                actor_user_id=uid,
                                recorded_at=updated_at,
                            )
                        )
            append_state_history(
                pg,
                entity_type="user_governance",
                entity_id=uid,
                version_seq=1,
                prev_status=None,
                next_status=u["status"] or "pending_verification",
                changed_fields={"role": u["role"] or "user", "migrated_from": "v1"},
                reason="migrated_from_v1",
                actor_user_id=approved_by or uid,
                valid_from=created_at,
            )
        migrated_counts["users"] = len(users)

        # ------------------------------------------------------------------
        # 2. Sessions, One-Time Tokens, Audit Events, HTTP Events, Emails
        # ------------------------------------------------------------------
        sessions = _rows(src, "auth_sessions")
        for s in sessions:
            if str(s["user_id"]) not in valid_user_ids:
                continue
            pg.add(
                AuthSession(
                    id=str(s["id"]),
                    user_id=str(s["user_id"]),
                    token_hash=s["token_hash"],
                    expires_at=_dt(s["expires_at"], utcnow()),
                    revoked_at=_dt(s["revoked_at"]),
                    ip_address=s["ip_address"],
                    user_agent=s["user_agent"],
                    created_at=_dt(s["created_at"], utcnow()),
                    last_seen_at=_dt(s["last_seen_at"], utcnow()),
                )
            )
        migrated_counts["auth_sessions"] = len(sessions)

        tokens = _rows(src, "one_time_tokens")
        for t in tokens:
            if str(t["user_id"]) not in valid_user_ids:
                continue
            pg.add(
                OneTimeToken(
                    id=str(t["id"]),
                    user_id=str(t["user_id"]),
                    token_type=t["token_type"],
                    token_hash=t["token_hash"],
                    expires_at=_dt(t["expires_at"], utcnow()),
                    used_at=_dt(t["used_at"]),
                    created_at=_dt(t["created_at"], utcnow()),
                )
            )
        migrated_counts["one_time_tokens"] = len(tokens)

        audits = _rows(src, "audit_events", "created_at ASC")
        for a in audits:
            pg.add(
                AuditEvent(
                    id=str(a["id"]),
                    actor_user_id=str(a["actor_user_id"]) if a["actor_user_id"] in valid_user_ids else None,
                    target_user_id=str(a["target_user_id"]) if a["target_user_id"] in valid_user_ids else None,
                    action=a["action"],
                    before_state=a["before_state"],
                    after_state=a["after_state"],
                    ip_address=a["ip_address"],
                    user_agent=a["user_agent"],
                    context_json=a["context_json"],
                    created_at=_dt(a["created_at"], utcnow()),
                )
            )
        migrated_counts["audit_events"] = len(audits)

        http_evs = _rows(src, "http_request_events", "created_at ASC")
        for h in http_evs:
            pg.add(
                HttpRequestEvent(
                    id=str(h["id"]),
                    method=h["method"],
                    path=h["path"],
                    status_code=int(h["status_code"]),
                    duration_ms=int(h["duration_ms"] or 0),
                    ip_address=h["ip_address"],
                    user_agent=h["user_agent"],
                    actor_user_id=str(h["actor_user_id"]) if h["actor_user_id"] in valid_user_ids else None,
                    classification=h["classification"] or "clean",
                    severity=h["severity"] or "info",
                    signals=h["signals"],
                    created_at=_dt(h["created_at"], utcnow()),
                )
            )
        migrated_counts["http_request_events"] = len(http_evs)

        emails = _rows(src, "email_deliveries", "created_at ASC")
        for em in emails:
            eid = str(em["id"])
            created_at = _dt(em["created_at"], utcnow())
            uid = str(em["user_id"]) if em["user_id"] in valid_user_ids else None
            pg.add(EmailDelivery(id=eid, user_id=uid, recipient_email=None, template=em["template"], created_at=created_at))
            pg.flush()
            pg.add(
                EmailDeliveryStatusEvent(
                    delivery_id=eid,
                    version_seq=1,
                    delivery_status=em["delivery_status"] or "queued",
                    provider_message_id=em["provider_message_id"],
                    recorded_at=created_at,
                )
            )
        migrated_counts["email_deliveries"] = len(emails)

        blocked_ips = _rows(src, "blocked_ips", "blocked_at ASC")
        for bip in blocked_ips:
            blocked_at = _dt(bip["blocked_at"], utcnow())
            pg.add(
                BlockedIpEvent(
                    ip_address=bip["ip_address"],
                    version_seq=1,
                    action="quarantined",
                    reason=bip["reason"] or "Automated IPS quarantine",
                    attack_category=bip["attack_category"] or "unknown",
                    hit_count=int(bip["hit_count"] or 1),
                    expires_at=_dt(bip["expires_at"]),
                    actor=bip["created_by"] or "auto_ips",
                    recorded_at=blocked_at,
                )
            )
            append_state_history(
                pg,
                entity_type="blocked_ip",
                entity_id=bip["ip_address"],
                version_seq=1,
                prev_status=None,
                next_status="quarantined",
                changed_fields={"attack_category": bip["attack_category"]},
                reason="migrated_from_v1",
                valid_from=blocked_at,
            )
        migrated_counts["blocked_ips"] = len(blocked_ips)

        sys_settings = _rows(src, "system_settings")
        for st in sys_settings:
            upd_at = _dt(st["updated_at"], utcnow())
            actor = str(st["updated_by_user_id"]) if st["updated_by_user_id"] in valid_user_ids else None
            pg.add(
                SystemSettingVersion(
                    setting_key=st["key"],
                    version_seq=1,
                    setting_value=st["value"] or "",
                    reason="migrated_from_v1",
                    actor_user_id=actor,
                    recorded_at=upd_at,
                )
            )
        migrated_counts["system_settings"] = len(sys_settings)

        # ------------------------------------------------------------------
        # 3. GitHub Connections & CVE Intel
        # ------------------------------------------------------------------
        gh_conns = _rows(src, "github_connections", "connected_at ASC")
        for gh in gh_conns:
            uid = str(gh["user_id"])
            if uid not in valid_user_ids:
                continue
            revoked_at = _dt(gh["revoked_at"])
            conn_at = _dt(gh["connected_at"], utcnow())
            is_rev = revoked_at is not None
            pg.add(
                GitHubConnectionVersion(
                    user_id=uid,
                    version_seq=1,
                    github_user_id=int(gh["github_user_id"]),
                    github_login=gh["github_login"],
                    avatar_url=gh["avatar_url"],
                    token_encrypted=gh["token_encrypted"],
                    refresh_token_encrypted=gh["refresh_token_encrypted"],
                    token_expires_at=_dt(gh["token_expires_at"]),
                    scopes=gh["scopes"] or "",
                    needs_reauth=bool(gh["needs_reauth"]),
                    is_revoked=is_rev,
                    revoked_at=revoked_at,
                    actor_user_id=uid,
                    recorded_at=revoked_at or conn_at,
                )
            )
            append_state_history(
                pg,
                entity_type="github_connection",
                entity_id=uid,
                version_seq=1,
                prev_status=None,
                next_status="revoked" if is_rev else ("needs_reauth" if gh["needs_reauth"] else "connected"),
                reason="migrated_from_v1",
                actor_user_id=uid,
                valid_from=conn_at,
            )
        migrated_counts["github_connections"] = len(gh_conns)

        cves = _rows(src, "cve_intel_cache")
        for c in cves:
            pg.add(
                CveIntelVersion(
                    cve_id=c["cve_id"],
                    version_seq=1,
                    is_kev=bool(c["is_kev"]),
                    kev_vendor=c["kev_vendor"],
                    kev_product=c["kev_product"],
                    kev_date_added=c["kev_date_added"],
                    kev_due_date=c["kev_due_date"],
                    kev_ransomware_use=c["kev_ransomware_use"],
                    epss_score=c["epss_score"],
                    epss_percentile=c["epss_percentile"],
                    recorded_at=_dt(c["updated_at"], utcnow()),
                )
            )
        migrated_counts["cve_intel_cache"] = len(cves)

        # ------------------------------------------------------------------
        # 4. Projects -> Hub + Config Version + Repo Link Version + 1NF Lists
        # ------------------------------------------------------------------
        projects = _rows(src, "projects", "created_at ASC")
        valid_project_ids: set[str] = {str(p["id"]) for p in projects}
        for p in projects:
            pid = str(p["id"])
            owner_id = str(p["owner_user_id"])
            created_at = _dt(p["created_at"], utcnow())
            updated_at = _dt(p["updated_at"], created_at)
            scan_opts = _parse_json(p["scan_options_json"], {}) or {}
            engines = scan_opts.get("engines") if isinstance(scan_opts, dict) else None
            excludes = scan_opts.get("path_excludes") if isinstance(scan_opts, dict) else None
            scan_mode = (scan_opts.get("scan_mode") if isinstance(scan_opts, dict) else None) or "rules_plus_ai"
            scan_scope = (scan_opts.get("scan_scope") if isinstance(scan_opts, dict) else None) or "full"
            fail_sev = (scan_opts.get("fail_severity") if isinstance(scan_opts, dict) else None) or "off"

            pg.add(ProjectHub(id=pid, owner_user_id=owner_id, created_at=created_at))
            pg.flush()
            pg.add(
                ProjectConfigVersion(
                    project_id=pid,
                    version_seq=1,
                    name=p["name"],
                    description=p["description"] or "",
                    security_level=p["security_level"] or "strict",
                    criticality=p["criticality"] or "medium",
                    base_url=p["base_url"],
                    notify_email_default=True if p["notify_email_default"] is None else bool(p["notify_email_default"]),
                    notify_in_app_default=True if p["notify_in_app_default"] is None else bool(p["notify_in_app_default"]),
                    sla_critical_days=int(p["sla_critical_days"] if p["sla_critical_days"] is not None else 7),
                    sla_high_days=int(p["sla_high_days"] if p["sla_high_days"] is not None else 14),
                    sla_medium_days=int(p["sla_medium_days"] if p["sla_medium_days"] is not None else 30),
                    sla_low_days=int(p["sla_low_days"] if p["sla_low_days"] is not None else 90),
                    require_suppression_approval=bool(p["require_suppression_approval"]),
                    allow_developer_scans=bool(p["allow_developer_scans"]),
                    scan_mode=scan_mode,
                    scan_scope=scan_scope,
                    fail_severity=fail_sev,
                    is_tombstone=False,
                    reason="migrated_from_v1",
                    actor_user_id=owner_id,
                    recorded_at=updated_at,
                )
            )
            eng_list = engines if isinstance(engines, list) and engines else list(ALL_ENGINES)
            seen_eng: set[str] = set()
            for eng in eng_list:
                en = str(eng).strip()[:48]
                if en and en not in seen_eng:
                    seen_eng.add(en)
                    pg.add(ProjectScanEngine(project_id=pid, config_version_seq=1, engine_name=en, recorded_at=updated_at))
            if isinstance(excludes, list):
                seen_ex: set[str] = set()
                for ex in excludes:
                    pat = str(ex).strip()[:128]
                    if pat and pat not in seen_ex:
                        seen_ex.add(pat)
                        pg.add(ProjectPathExclude(project_id=pid, config_version_seq=1, glob_pattern=pat, recorded_at=updated_at))

            pg.add(
                ProjectRepoLinkVersion(
                    project_id=pid,
                    version_seq=1,
                    github_repo_id=p["github_repo_id"],
                    github_repo_full_name=p["github_repo_full_name"],
                    github_default_branch=p["github_default_branch"],
                    github_html_url=p["github_html_url"],
                    auto_scan_on_push=bool(p["auto_scan_on_push"]),
                    auto_scan_branch=p["auto_scan_branch"],
                    github_webhook_id=p["github_webhook_id"],
                    github_webhook_secret=p["github_webhook_secret"],
                    is_unlinked=p["github_repo_id"] is None and p["github_repo_full_name"] is None,
                    actor_user_id=owner_id,
                    recorded_at=updated_at,
                )
            )
            branches = _parse_json(p["monitored_branches_json"], [])
            if isinstance(branches, list):
                seen_br: set[str] = set()
                for br in branches:
                    bname = str(br).strip()[:128]
                    if bname and bname not in seen_br:
                        seen_br.add(bname)
                        pg.add(ProjectMonitoredBranch(project_id=pid, link_version_seq=1, branch_name=bname, recorded_at=updated_at))

            append_state_history(
                pg,
                entity_type="project",
                entity_id=pid,
                version_seq=1,
                prev_status=None,
                next_status="active",
                changed_fields={"name": p["name"], "github_repo_full_name": p["github_repo_full_name"]},
                reason="migrated_from_v1",
                actor_user_id=owner_id,
                valid_from=created_at,
            )
        migrated_counts["projects"] = len(projects)

        # ------------------------------------------------------------------
        # 5. Project Members -> Memberships Hub + History
        # ------------------------------------------------------------------
        members = _rows(src, "project_members", "created_at ASC")
        for m in members:
            mid = str(m["id"])
            pid = str(m["project_id"])
            uid = str(m["user_id"])
            if pid not in valid_project_ids or uid not in valid_user_ids:
                continue
            created_at = _dt(m["created_at"], utcnow())
            invited_at = _dt(m["invited_at"], created_at)
            responded_at = _dt(m["responded_at"])
            added_by = str(m["added_by_user_id"]) if m["added_by_user_id"] in valid_user_ids else None
            pg.add(ProjectMembershipHub(id=mid, project_id=pid, user_id=uid, created_at=created_at))
            pg.flush()
            pg.add(
                ProjectMembershipHistory(
                    membership_id=mid,
                    project_id=pid,
                    user_id=uid,
                    version_seq=1,
                    role=m["role"] or "developer",
                    invite_status=m["invite_status"] or "accepted",
                    is_removed=False,
                    invited_at=invited_at,
                    responded_at=responded_at,
                    reason="migrated_from_v1",
                    actor_user_id=added_by or uid,
                    recorded_at=responded_at or invited_at,
                )
            )
            append_state_history(
                pg,
                entity_type="project_membership",
                entity_id=mid,
                version_seq=1,
                prev_status=None,
                next_status=m["invite_status"] or "accepted",
                changed_fields={"project_id": pid, "user_id": uid, "role": m["role"] or "developer"},
                reason="migrated_from_v1",
                actor_user_id=added_by or uid,
                valid_from=invited_at,
            )
        migrated_counts["project_members"] = len(members)

        # ------------------------------------------------------------------
        # 6. Scans -> Hub + Engines + Excludes + Commits + Shares + State
        # ------------------------------------------------------------------
        scans = _rows(src, "scans", "created_at ASC")
        valid_scan_ids: set[str] = {str(sc["id"]) for sc in scans}
        for sc in scans:
            sid = str(sc["id"])
            pid = str(sc["project_id"])
            uid = str(sc["created_by_user_id"])
            if pid not in valid_project_ids or uid not in valid_user_ids:
                continue
            created_at = _dt(sc["created_at"], utcnow())
            started_at = _dt(sc["started_at"])
            finished_at = _dt(sc["finished_at"])
            opts = _parse_json(sc["options_json"], {}) or {}
            engines = opts.get("engines") if isinstance(opts, dict) else None
            excludes = opts.get("path_excludes") if isinstance(opts, dict) else None
            fail_sev = (opts.get("fail_severity") if isinstance(opts, dict) else None) or "off"

            pg.add(
                ScanHub(
                    id=sid,
                    project_id=pid,
                    created_by_user_id=uid,
                    target=sc["target"],
                    source=sc["source"] or "manual",
                    security_level=sc["security_level"] or "strict",
                    scan_mode=sc["scan_mode"] or "rules_plus_ai",
                    scan_scope=sc["scan_scope"] or "full",
                    ref=sc["ref"],
                    fail_severity=fail_sev,
                    notify_email=True if sc["notify_email"] is None else bool(sc["notify_email"]),
                    notify_in_app=True if sc["notify_in_app"] is None else bool(sc["notify_in_app"]),
                    eta_seconds=sc["eta_seconds"],
                    created_at=created_at,
                )
            )
            pg.flush()

            eng_list = engines if isinstance(engines, list) and engines else list(ALL_ENGINES)
            seen_seng: set[str] = set()
            for eng in eng_list:
                en = str(eng).strip()[:48]
                if en and en not in seen_seng:
                    seen_seng.add(en)
                    pg.add(ScanEngineSelection(scan_id=sid, engine_name=en))
            if isinstance(excludes, list):
                seen_sex: set[str] = set()
                for ex in excludes:
                    pat = str(ex).strip()[:128]
                    if pat and pat not in seen_sex:
                        seen_sex.add(pat)
                        pg.add(ScanPathExcludeSnapshot(scan_id=sid, glob_pattern=pat))

            if any(sc[k] for k in ("commit_sha", "commit_short", "commit_message", "commit_author", "git_history_json")):
                hist_parsed = _parse_json(sc["git_history_json"], None)
                hist_sha = blobs.ensure_json(hist_parsed) if hist_parsed is not None else None
                pg.add(
                    ScanCommitContext(
                        scan_id=sid,
                        version_seq=1,
                        commit_sha=sc["commit_sha"],
                        commit_short=sc["commit_short"],
                        commit_message=sc["commit_message"][:512] if sc["commit_message"] else None,
                        commit_author=sc["commit_author"][:256] if sc["commit_author"] else None,
                        history_blob_sha256=hist_sha,
                        recorded_at=started_at or created_at,
                    )
                )

            if sc["share_token"]:
                pg.add(
                    ScanShareVersion(
                        scan_id=sid,
                        version_seq=1,
                        share_token=sc["share_token"],
                        is_revoked=False,
                        actor_user_id=uid,
                        recorded_at=finished_at or created_at,
                    )
                )

            summary_dict = _parse_json(sc["summary_json"], {})
            risk_dict = _parse_json(sc["risk_summary_json"], {})
            sum_sha = blobs.ensure_json(summary_dict) if sc["summary_json"] else None
            risk_sha = blobs.ensure_json(risk_dict) if sc["risk_summary_json"] else None
            findings_cnt = int((summary_dict or {}).get("findings_count") or 0) if isinstance(summary_dict, dict) else 0
            max_risk_val = float((summary_dict or {}).get("max_risk") or (risk_dict or {}).get("max_risk") or 0.0) if isinstance(summary_dict, dict) else 0.0

            state_row = ScanStateHistory(
                scan_id=sid,
                version_seq=1,
                status=sc["status"] or "queued",
                error_message=sc["error_message"],
                cancel_requested=bool(sc["cancel_requested"]),
                raw_findings_count=int(sc["raw_findings_count"] or 0),
                correlated_findings_count=int(sc["correlated_findings_count"] or 0),
                kev_findings_count=int(sc["kev_findings_count"] or 0),
                findings_count=findings_cnt,
                max_risk=max_risk_val,
                summary_blob_sha256=sum_sha,
                risk_summary_blob_sha256=risk_sha,
                started_at=started_at,
                finished_at=finished_at,
                eta_seconds=sc["eta_seconds"],
                actor_user_id=uid,
                recorded_at=finished_at or started_at or created_at,
            )
            pg.add(state_row)
            pg.flush()

            by_sev = risk_dict.get("by_severity") if isinstance(risk_dict, dict) else None
            if isinstance(by_sev, dict):
                for sev, cnt in by_sev.items():
                    pg.add(ScanSeverityCount(scan_state_id=state_row.id, severity=str(sev)[:16], count=int(cnt or 0)))

            if sc["progress_json"] and sc["status"] in {"queued", "running", "cancelling"}:
                pg.add(
                    ScanLiveProgress(
                        scan_id=sid,
                        progress_json=_parse_json(sc["progress_json"], sc["progress_json"]),
                        updated_at=utcnow(),
                    )
                )

            append_state_history(
                pg,
                entity_type="scan",
                entity_id=sid,
                version_seq=1,
                prev_status=None,
                next_status=sc["status"] or "queued",
                changed_fields={"project_id": pid, "ref": sc["ref"], "migrated_from": "v1"},
                reason="migrated_from_v1",
                actor_user_id=uid,
                valid_from=created_at,
            )
        migrated_counts["scans"] = len(scans)

        # ------------------------------------------------------------------
        # 7. Findings -> VulnRuleCatalog + Occurrences + 1NF Child Tables
        # ------------------------------------------------------------------
        rule_cache: dict[tuple[str, str | None, str, str | None, str | None], str] = {}
        findings = _rows(src, "findings", "created_at ASC")
        for f in findings:
            fid = str(f["id"])
            sid = str(f["scan_id"])
            if sid not in valid_scan_ids:
                continue
            created_at = _dt(f["created_at"], utcnow())
            eng = (f["engine"] or "unknown")[:32]
            rid = f["rule_id"][:256] if f["rule_id"] else None
            vfam = (f["vuln_family"] or "other")[:32]
            cwe = f["cwe"][:32] if f["cwe"] else None
            owasp = f["owasp_category"][:64] if f["owasp_category"] else None
            rkey = (eng, rid, vfam, cwe, owasp)
            rule_cat_id = rule_cache.get(rkey)
            if rule_cat_id is None:
                rule_cat_id = str(uuid4())
                pg.add(
                    VulnRuleCatalog(
                        id=rule_cat_id,
                        engine=eng,
                        rule_id=rid,
                        vuln_family=vfam,
                        cwe=cwe,
                        owasp_category=owasp,
                        default_title=(f["title"] or "")[:512] or None,
                        created_at=created_at,
                    )
                )
                pg.flush()
                rule_cache[rkey] = rule_cat_id

            raw_sha = blobs.ensure_raw_text_or_json(f["raw_json"])
            pg.add(
                FindingOccurrence(
                    id=fid,
                    scan_id=sid,
                    rule_catalog_id=rule_cat_id,
                    cve_id=f["cve_id"][:64] if f["cve_id"] else None,
                    severity=(f["severity"] or "info")[:16],
                    title=(f["title"] or "Finding")[:512],
                    message=f["message"],
                    file_path=f["file_path"][:1024] if f["file_path"] else None,
                    line_start=f["line_start"],
                    line_end=f["line_end"],
                    snippet=f["snippet"],
                    risk_score=float(f["risk_score"] or 0.0),
                    confidence_level=(f["confidence_level"] or "medium")[:32],
                    engine_count=int(f["engine_count"] or 1),
                    is_kev=bool(f["is_kev"]),
                    kev_due_date=f["kev_due_date"],
                    epss_score=f["epss_score"],
                    epss_percentile=f["epss_percentile"],
                    effective_priority_score=float(f["effective_priority_score"] or 0.0),
                    sla_due_at=_dt(f["sla_due_at"]),
                    fingerprint=f["fingerprint"][:64] if f["fingerprint"] else None,
                    raw_payload_sha256=raw_sha,
                    created_at=created_at,
                )
            )
            pg.flush()

            matched = _parse_json(f["matched_engines_json"], None)
            if not isinstance(matched, list) or not matched:
                matched = [eng]
            seen_me: set[str] = set()
            for meng in matched:
                mn = str(meng).strip()[:48]
                if mn and mn not in seen_me:
                    seen_me.add(mn)
                    pg.add(FindingEngineDetection(finding_id=fid, engine_name=mn))

            pg.add(
                FindingWorkflowHistory(
                    finding_id=fid,
                    version_seq=1,
                    status=f["status"] or "open",
                    reason="migrated_from_v1",
                    recorded_at=created_at,
                )
            )

            cm_parsed = _parse_json(f["countermeasures_json"], None)
            if f["ai_verdict"] or f["ai_rationale"] or cm_parsed:
                cm_sha = blobs.ensure_json(cm_parsed) if cm_parsed else None
                triage_row = FindingAiTriage(
                    finding_id=fid,
                    version_seq=1,
                    ai_verdict=f["ai_verdict"],
                    ai_rationale=f["ai_rationale"],
                    countermeasures_blob_sha256=cm_sha,
                    recorded_at=created_at,
                )
                pg.add(triage_row)
                pg.flush()
                if isinstance(cm_parsed, list):
                    for idx, item in enumerate(cm_parsed):
                        if isinstance(item, dict):
                            pg.add(
                                FindingCountermeasure(
                                    triage_id=triage_row.id,
                                    item_order=idx,
                                    title=str(item.get("title") or "Remediation")[:256],
                                    steps_json=item.get("steps") or [],
                                )
                            )

            if f["remediation_pr_url"] and f["remediation_pr_number"] is not None and f["remediation_branch"]:
                pg.add(
                    FindingRemediationPr(
                        finding_id=fid,
                        version_seq=1,
                        pr_url=f["remediation_pr_url"][:512],
                        pr_number=int(f["remediation_pr_number"]),
                        branch_name=f["remediation_branch"][:128],
                        pr_state=(f["remediation_pr_state"] or "open")[:32],
                        recorded_at=_dt(f["remediation_created_at"], created_at),
                    )
                )

            append_state_history(
                pg,
                entity_type="finding",
                entity_id=fid,
                version_seq=1,
                prev_status=None,
                next_status=f["status"] or "open",
                reason="migrated_from_v1",
                valid_from=created_at,
            )
        migrated_counts["findings"] = len(findings)

        # ------------------------------------------------------------------
        # 8. SBOM Artifacts & Finding Suppressions & Notifications
        # ------------------------------------------------------------------
        sboms = _rows(src, "scan_sbom_artifacts", "created_at ASC")
        for sb in sboms:
            sid = str(sb["scan_id"])
            pid = str(sb["project_id"])
            if sid not in valid_scan_ids or pid not in valid_project_ids:
                continue
            created_at = _dt(sb["created_at"], utcnow())
            sbom_dict = _parse_json(sb["sbom_json"], {})
            sbom_sha = blobs.ensure_json(sbom_dict if isinstance(sbom_dict, dict) else {})
            assert sbom_sha is not None
            ver = ScanSbomVersion(
                scan_id=sid,
                project_id=pid,
                version_seq=1,
                spec_version=(sb["spec_version"] or "CycloneDX-1.5")[:32],
                component_count=int(sb["component_count"] or 0),
                policy_violations_count=int(sb["policy_violations_count"] or 0),
                sbom_blob_sha256=sbom_sha,
                recorded_at=created_at,
            )
            pg.add(ver)
            pg.flush()
            lic = _parse_json(sb["license_summary_json"], {})
            if isinstance(lic, dict):
                seen_buckets: set[str] = set()
                for bucket, count in lic.items():
                    if isinstance(count, dict):
                        for sub_k, sub_v in count.items():
                            kname = f"{bucket}:{sub_k}"[:48]
                            if kname not in seen_buckets:
                                seen_buckets.add(kname)
                                pg.add(ScanSbomLicenseCount(sbom_version_id=ver.id, license_bucket=kname, component_count=int(sub_v or 0)))
                    else:
                        bname = str(bucket)[:48]
                        if bname not in seen_buckets:
                            seen_buckets.add(bname)
                            pg.add(ScanSbomLicenseCount(sbom_version_id=ver.id, license_bucket=bname, component_count=int(count or 0)))
        migrated_counts["scan_sbom_artifacts"] = len(sboms)

        supps = _rows(src, "finding_suppressions", "created_at ASC")
        for sp in supps:
            sup_id = str(sp["id"])
            pid = str(sp["project_id"])
            creator = str(sp["created_by_user_id"])
            if pid not in valid_project_ids or creator not in valid_user_ids:
                continue
            created_at = _dt(sp["created_at"], utcnow())
            reviewed_at = _dt(sp["reviewed_at"])
            req_by = str(sp["requested_by_user_id"]) if sp["requested_by_user_id"] in valid_user_ids else None
            rev_by = str(sp["reviewed_by_user_id"]) if sp["reviewed_by_user_id"] in valid_user_ids else None
            pg.add(
                SuppressionDecision(
                    suppression_id=sup_id,
                    project_id=pid,
                    fingerprint=(sp["fingerprint"] or "")[:64],
                    version_seq=1,
                    status=sp["status"] or "approved",
                    suppression_type=sp["suppression_type"] or "false_positive",
                    reason=sp["reason"][:512] if sp["reason"] else None,
                    justification=sp["justification"],
                    created_by_user_id=creator,
                    requested_by_user_id=req_by,
                    reviewed_by_user_id=rev_by,
                    reviewed_at=reviewed_at,
                    expires_at=_dt(sp["expires_at"]),
                    is_tombstone=False,
                    actor_user_id=rev_by or creator,
                    recorded_at=reviewed_at or created_at,
                )
            )
            append_state_history(
                pg,
                entity_type="suppression",
                entity_id=sup_id,
                version_seq=1,
                prev_status=None,
                next_status=sp["status"] or "approved",
                changed_fields={"project_id": pid, "fingerprint": sp["fingerprint"]},
                reason="migrated_from_v1",
                actor_user_id=rev_by or creator,
                valid_from=created_at,
            )
        migrated_counts["finding_suppressions"] = len(supps)

        notifs = _rows(src, "app_notifications", "created_at ASC")
        for n in notifs:
            nid = str(n["id"])
            uid = str(n["user_id"])
            if uid not in valid_user_ids:
                continue
            created_at = _dt(n["created_at"], utcnow())
            read_at = _dt(n["read_at"])
            arch_at = _dt(n["archived_at"])
            meta_sha = blobs.ensure_raw_text_or_json(n["metadata_json"])
            pg.add(
                NotificationHub(
                    id=nid,
                    user_id=uid,
                    scan_id=str(n["scan_id"]) if n["scan_id"] in valid_scan_ids else None,
                    project_id=str(n["project_id"]) if n["project_id"] in valid_project_ids else None,
                    sender_user_id=str(n["sender_user_id"]) if n["sender_user_id"] in valid_user_ids else None,
                    category=n["category"] or "scan",
                    priority=n["priority"] or "normal",
                    title=n["title"],
                    body=n["body"] or "",
                    action_url=n["action_url"],
                    action_label=n["action_label"],
                    metadata_blob_sha256=meta_sha,
                    created_at=created_at,
                )
            )
            pg.flush()
            nstate = "archived" if arch_at else ("read" if read_at else "unread")
            pg.add(
                NotificationStatusHistory(
                    notification_id=nid,
                    version_seq=1,
                    state=nstate,
                    actor_user_id=uid,
                    recorded_at=arch_at or read_at or created_at,
                )
            )
        migrated_counts["app_notifications"] = len(notifs)

        pg.commit()

        # Verify source vs target row parity + views + hash chain
        verification = verify_parity(src, pg)
        return {
            "migrated_counts": migrated_counts,
            "verification": verification,
        }
    finally:
        src.close()


def verify_parity(src: sqlite3.Connection, pg: Session) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    pairs = [
        ("users", "users_hub", "v_users_current"),
        ("projects", "projects_hub", "v_projects_current"),
        ("project_members", "project_memberships", "v_project_members_current"),
        ("scans", "scans_hub", "v_scans_current"),
        ("findings", "finding_occurrences", "v_findings_current"),
        ("finding_suppressions", "suppression_decisions", "v_suppressions_current"),
        ("app_notifications", "notifications_hub", "v_notifications_current"),
        ("audit_events", "audit_events", None),
        ("http_request_events", "http_request_events", None),
        ("email_deliveries", "email_deliveries", None),
        ("blocked_ips", "blocked_ip_events", "v_blocked_ips_current"),
        ("system_settings", "system_setting_versions", "v_system_settings_current"),
        ("github_connections", "github_connection_versions", None),
        ("cve_intel_cache", "cve_intel_versions", "v_cve_intel_current"),
        ("scan_sbom_artifacts", "scan_sbom_versions", None),
    ]
    all_ok = True
    for src_tbl, pg_tbl, pg_view in pairs:
        sc = _sqlite_count(src, src_tbl)
        pc = int(pg.execute(text(f"SELECT COUNT(*) FROM {pg_tbl}")).scalar() or 0)
        vc = int(pg.execute(text(f"SELECT COUNT(*) FROM {pg_view}")).scalar() or 0) if pg_view else None
        ok = (sc == pc) and (vc is None or sc == vc)
        if not ok:
            all_ok = False
        checks.append(
            {
                "source_table": src_tbl,
                "source_count": sc,
                "target_table": pg_tbl,
                "target_count": pc,
                "target_view": pg_view,
                "view_count": vc,
                "ok": ok,
            }
        )

    chain = verify_state_history_chain(pg)
    if not chain.get("valid"):
        all_ok = False
    return {"all_ok": all_ok, "checks": checks, "chain": chain}


def main() -> int:
    parser = argparse.ArgumentParser(description="VERITAS Zero-Loss SQLite v1 -> PostgreSQL v2 ETL")
    parser.add_argument("--source-sqlite", required=True, help="Path to v1 SQLite database file")
    parser.add_argument("--target-url", default=os.environ.get("DATABASE_URL", ""), help="Target SQLAlchemy URL")
    parser.add_argument(
        "--dry-run-reset",
        action="store_true",
        help="Drop and recreate v2 tables on target DB before loading (TESTING ONLY)",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Only verify source SQLite vs target PostgreSQL parity and hash chain",
    )
    parser.add_argument(
        "--grant-app-role",
        default="",
        help="Optional non-owner PostgreSQL runtime role (e.g. veritas_app) to grant INSERT/SELECT permissions",
    )
    args = parser.parse_args()

    if not args.target_url:
        print("ERROR: --target-url or DATABASE_URL is required.", file=sys.stderr)
        return 2
    sqlite_path = Path(args.source_sqlite).resolve()
    if not sqlite_path.exists():
        print(f"ERROR: Source SQLite database not found: {sqlite_path}", file=sys.stderr)
        return 2

    engine = create_engine(args.target_url, future=True)
    SessionCls = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionCls() as pg:
        if args.verify_only:
            src = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
            src.row_factory = sqlite3.Row
            try:
                res = verify_parity(src, pg)
            finally:
                src.close()
            print(json.dumps(res, indent=2, default=str))
            return 0 if res["all_ok"] else 1

        result = migrate(sqlite_path, pg, dry_run_reset=args.dry_run_reset)
        if args.grant_app_role:
            apply_veritas_app_role_grants(engine, app_role=args.grant_app_role)
        print(json.dumps(result, indent=2, default=str))
        return 0 if result["verification"]["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
