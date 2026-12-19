from __future__ import annotations

import json
import logging
import secrets
from datetime import datetime, timedelta
from typing import Any

from fastapi import HTTPException
from sqlalchemy import column, func, select, table, text
from sqlalchemy.orm import Session

from app.core.config import (
    APP_ENV,
    PUBLIC_APP_URL,
    SCAN_CONCURRENT_LIMIT,
    SCAN_RATE_LIMIT,
    SCAN_RATE_WINDOW_SECONDS,
)
from app.core.crypto import encrypt_secret
from app.core.rate_limit import rate_limiter
from app.core.time import ensure_utc, to_iso_utc, utcnow
from app.services import email as email_svc
from app.services import github as github_svc
from app.services import notifications as notif_svc
from app.services.audit import record_audit_event
from app.services.engines import ALL_ENGINES, DEFAULT_ENGINES
from app.services.engines.dast_probe import DastTargetBlockedError, validate_dast_target_url
from app.services.engines.normalize import finding_fingerprint, public_repo_path
from app.services.engines.trivy_sbom import analyze_cyclonedx_sbom
from app.services.scan_clone import CloneError, validate_git_ref
from app.services.scan_runner import enqueue_scan, estimate_eta_seconds, run_scan_job
from app.services.store_common import FindingView, MemberView, ProjectView, SbomView, ScanView, SuppressionView
from app.services.store_identity import (
    get_user_by_email,
    get_user_by_id,
    get_user_by_username,
    list_users as list_users_v2,
)
from app.services.store_projects import (
    append_project_config,
    append_project_repo_link,
    create_project as create_project_v2,
    get_project,
    get_project_member,
    list_project_members as list_project_members_v2,
    list_projects as list_projects_v2,
    list_user_accepted_project_ids,
    list_user_pending_memberships,
    upsert_project_membership,
)
from app.services.store_scans import (
    append_finding_workflow,
    append_scan_share,
    append_scan_state,
    create_scan as create_scan_v2,
    get_finding,
    get_latest_sbom,
    get_scan,
    get_scan_by_share_token,
    get_suppression,
    list_scan_findings,
    list_scans as list_scans_v2,
    list_suppressions,
    upsert_scan_progress,
    upsert_suppression,
)
from app.services.ws_hub import workspace_broadcaster

FINDING_STATUSES = {"open", "triage", "fixed", "false_positive"}
VALID_FINDING_STATUS = FINDING_STATUSES
VALID_MEMBER_ROLES = {"security_lead", "developer", "auditor"}
_SEVERITY_KEYS = ("critical", "high", "medium", "low", "info")
logger = logging.getLogger(__name__)


def _parse_ts(val: datetime | str | None) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return ensure_utc(val)
    try:
        return ensure_utc(datetime.fromisoformat(str(val).replace("Z", "+00:00")))
    except ValueError:
        return None


def _empty_severity() -> dict[str, int]:
    return {k: 0 for k in _SEVERITY_KEYS}


def _normalize_severity_counts(raw: dict | None) -> dict[str, int]:
    out = _empty_severity()
    if not isinstance(raw, dict):
        return out
    for key, value in raw.items():
        k = str(key or "").lower()
        if k in out:
            try:
                out[k] = max(0, int(value))
            except (TypeError, ValueError):
                out[k] = 0
    return out


def _accessible_project_ids(db: Session, user: Any) -> list[str]:
    owned_ids = [p.id for p in list_projects_v2(db, owner_user_id=user.id)]
    member_ids = list_user_accepted_project_ids(db, user.id)
    seen = set(owned_ids)
    out = list(owned_ids)
    for pid in member_ids:
        if pid not in seen:
            seen.add(pid)
            out.append(pid)
    return out


def _normalize_branches(raw: list[str] | None, *, fallback: str | None = None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in raw or []:
        cleaned = str(item or "").strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned[:128])
    if not out and fallback and fallback.strip():
        out.append(fallback.strip()[:128])
    return out[:25]


def project_monitored_branches(project: ProjectView | Any) -> list[str]:
    cached = getattr(project, "monitored_branches", None)
    if isinstance(cached, list) and cached:
        return _normalize_branches(cached)
    raw = getattr(project, "monitored_branches_json", None)
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, list):
                branches = _normalize_branches(loaded)
                if branches:
                    return branches
        except Exception as exc:
            logger.debug("Failed parsing monitored branches JSON: %s", exc)
    fallback = getattr(project, "auto_scan_branch", None) or getattr(project, "github_default_branch", None)
    return _normalize_branches([fallback] if fallback else None)


def _latest_finished_scan_ids(db: Session, proj_ids: list[str]) -> list[str]:
    """Return the most recent completed or failed scan ID for each accessible project."""
    if not proj_ids:
        return []
    scans = list_scans_v2(db, project_ids=proj_ids, limit=max(120, len(proj_ids) * 30))
    latest_by_project: dict[str, Any] = {}
    for scan in scans:
        if (scan.status or "").lower() not in ("completed", "failed"):
            continue
        pid = str(scan.project_id)
        prev = latest_by_project.get(pid)
        if prev is None:
            latest_by_project[pid] = scan
            continue
        scan_ts = scan.finished_at or scan.created_at
        prev_ts = prev.finished_at or prev.created_at
        if scan_ts and prev_ts and scan_ts > prev_ts:
            latest_by_project[pid] = scan
    return [s.id for s in latest_by_project.values()]


def _dashboard_charts(db: Session, user: Any) -> dict:
    """Compare previous scan runs + open-finding distributions for the user dashboard."""
    proj_ids = _accessible_project_ids(db, user)
    if not proj_ids:
        return {
            "runs": [],
            "open_by_severity": _empty_severity(),
            "open_by_severity_by_project": {},
            "open_by_family": {},
            "open_by_engine": {},
            "scan_outcomes": {"completed": 0, "failed": 0, "cancelled": 0, "running": 0, "queued": 0},
        }

    proj_map = {p.id: p.name for p in list_projects_v2(db, ids=proj_ids)}
    recent_scans = list_scans_v2(db, project_ids=proj_ids, limit=120)
    finished = [s for s in recent_scans if s.status in ("completed", "failed")]
    scan_ids = [s.id for s in finished]

    v_find = table(
        "v_findings_current",
        column("scan_id"),
        column("severity"),
        column("vuln_family"),
        column("engine"),
        column("status"),
    )
    v_scans = table("v_scans_current", column("id"), column("project_id"), column("status"))

    counts_per_scan: dict[str, int] = {}
    if scan_ids:
        for sid, cnt in db.execute(
            select(column("scan_id"), func.count())
            .select_from(v_find)
            .where(column("scan_id").in_(scan_ids))
            .group_by(column("scan_id"))
        ).all():
            counts_per_scan[str(sid)] = int(cnt or 0)

    with_findings = [s for s in finished if counts_per_scan.get(s.id, 0) > 0][:30]
    run_scans = list(reversed(with_findings if len(with_findings) >= 2 else finished[:30]))
    run_ids = [s.id for s in run_scans]

    sev_by_scan: dict[str, dict[str, int]] = {sid: _empty_severity() for sid in run_ids}
    total_by_scan: dict[str, int] = {sid: 0 for sid in run_ids}
    family_by_scan: dict[str, dict[str, int]] = {sid: {} for sid in run_ids}

    if run_ids:
        for sid, severity, count in db.execute(
            select(column("scan_id"), column("severity"), func.count())
            .select_from(v_find)
            .where(column("scan_id").in_(run_ids))
            .group_by(column("scan_id"), column("severity"))
        ).all():
            s_id = str(sid)
            key = str(severity or "info").lower()
            n = int(count)
            if s_id in sev_by_scan and key in sev_by_scan[s_id]:
                sev_by_scan[s_id][key] = n
            if s_id in total_by_scan:
                total_by_scan[s_id] += n
        for sid, family, count in db.execute(
            select(column("scan_id"), column("vuln_family"), func.count())
            .select_from(v_find)
            .where(column("scan_id").in_(run_ids))
            .group_by(column("scan_id"), column("vuln_family"))
        ).all():
            s_id = str(sid)
            if s_id in family_by_scan:
                family_by_scan[s_id][str(family or "other")] = int(count)

    runs: list[dict] = []
    for scan in run_scans:
        summary = dict(scan.summary) if isinstance(scan.summary, dict) else {}
        by_sev = sev_by_scan.get(scan.id) or _empty_severity()
        if not sum(by_sev.values()):
            by_sev = _normalize_severity_counts(summary.get("by_severity"))
        findings_count = total_by_scan.get(scan.id) or 0
        if not findings_count:
            findings_count = int(summary.get("findings_count") or sum(by_sev.values()) or 0)
        by_family = family_by_scan.get(scan.id) or {}
        if not by_family:
            by_family_raw = summary.get("by_family") if isinstance(summary.get("by_family"), dict) else {}
            by_family = {str(k): int(v or 0) for k, v in by_family_raw.items() if v}
        label = (scan.commit_short or (scan.commit_sha or "")[:7] or scan.target or "scan")[:16]
        runs.append(
            {
                "id": scan.id,
                "project_id": scan.project_id,
                "project_name": proj_map.get(scan.project_id, "Project"),
                "label": label,
                "status": scan.status,
                "created_at": scan.finished_at or scan.created_at,
                "findings_count": findings_count,
                "by_severity": by_sev,
                "by_family": by_family,
            }
        )

    latest_scan_ids = _latest_finished_scan_ids(db, proj_ids)

    open_by_severity = _empty_severity()
    open_by_severity_by_project: dict[str, dict[str, int]] = {}
    open_by_family: dict[str, int] = {}
    open_by_engine: dict[str, int] = {}

    if latest_scan_ids:
        for severity, count in db.execute(
            select(column("severity"), func.count())
            .select_from(v_find)
            .where(v_find.c.scan_id.in_(latest_scan_ids), v_find.c.status == "open")
            .group_by(column("severity"))
        ).all():
            key = str(severity or "info").lower()
            if key in open_by_severity:
                open_by_severity[key] = int(count)

        for project_id, severity, count in db.execute(
            select(v_scans.c.project_id, v_find.c.severity, func.count())
            .select_from(v_find.join(v_scans, v_find.c.scan_id == v_scans.c.id))
            .where(v_find.c.scan_id.in_(latest_scan_ids), v_find.c.status == "open")
            .group_by(v_scans.c.project_id, v_find.c.severity)
        ).all():
            pid = str(project_id)
            bucket = open_by_severity_by_project.setdefault(pid, _empty_severity())
            key = str(severity or "info").lower()
            if key in bucket:
                bucket[key] = int(count)

        for family, count in db.execute(
            select(v_find.c.vuln_family, func.count())
            .select_from(v_find)
            .where(v_find.c.scan_id.in_(latest_scan_ids), v_find.c.status == "open")
            .group_by(v_find.c.vuln_family)
            .order_by(func.count().desc())
            .limit(8)
        ).all():
            open_by_family[str(family or "other")] = int(count)

        for engine, count in db.execute(
            select(v_find.c.engine, func.count())
            .select_from(v_find)
            .where(v_find.c.scan_id.in_(latest_scan_ids), v_find.c.status == "open")
            .group_by(v_find.c.engine)
            .order_by(func.count().desc())
            .limit(8)
        ).all():
            open_by_engine[str(engine or "other")] = int(count)

    outcomes = {"completed": 0, "failed": 0, "cancelled": 0, "running": 0, "queued": 0}
    for status, count in db.execute(
        select(v_scans.c.status, func.count())
        .select_from(v_scans)
        .where(v_scans.c.project_id.in_(proj_ids))
        .group_by(v_scans.c.status)
    ).all():
        key = str(status or "").lower()
        if key:
            outcomes[key] = int(count)

    return {
        "runs": runs,
        "open_by_severity": open_by_severity,
        "open_by_severity_by_project": open_by_severity_by_project,
        "open_by_family": open_by_family,
        "open_by_engine": open_by_engine,
        "scan_outcomes": outcomes,
    }


def _resolve_project_security_flags(db: Session | None, project: ProjectView | Any, role: str | None) -> dict:
    allow_dev = bool(getattr(project, "allow_developer_scans", False))
    owner_gh_connected = True
    owner_gh_reauth = False
    if db is not None and getattr(project, "github_repo_id", None) is not None:
        owner_row = get_user_by_id(db, project.owner_user_id) if project.owner_user_id else None
        conn = github_svc.active_connection(db, owner_row) if owner_row else None
        if conn is None:
            owner_gh_connected = False
        elif bool(getattr(conn, "needs_reauth", False)):
            owner_gh_reauth = True

    eff_role = (role or "owner").lower()
    can_trigger = True
    block_reason: str | None = None
    if eff_role == "auditor":
        can_trigger = False
        block_reason = "Auditor role has read-only access."
    elif eff_role == "developer" and not allow_dev:
        can_trigger = False
        block_reason = "Only project owners and security leads can start scans unless developer scans are enabled in Governance."
    elif getattr(project, "github_repo_id", None) is not None and db is not None:
        if not owner_gh_connected:
            if eff_role != "owner":
                can_trigger = False
                block_reason = "Project owner must connect GitHub before scans can run on this repository."
        elif owner_gh_reauth:
            can_trigger = False
            block_reason = (
                "Project owner must reconnect GitHub before team scans can run."
                if eff_role != "owner"
                else "GitHub authorization expired — reconnect GitHub before scanning."
            )

    return {
        "allow_developer_scans": allow_dev,
        "owner_github_connected": owner_gh_connected,
        "owner_github_needs_reauth": owner_gh_reauth,
        "can_trigger_scan": can_trigger,
        "scan_block_reason": block_reason,
    }


def public_project(
    project: ProjectView | Any,
    *,
    my_role: str | None = None,
    my_invite_status: str | None = None,
    db: Session | None = None,
) -> dict:
    opts = project_scan_options(project)
    monitored = project_monitored_branches(project)
    flags = _resolve_project_security_flags(db, project, my_role)
    data = {
        "id": project.id,
        "name": project.name,
        "description": project.description or "",
        "github_repo_id": project.github_repo_id,
        "github_repo_full_name": project.github_repo_full_name,
        "github_default_branch": project.github_default_branch,
        "github_html_url": project.github_html_url,
        "security_level": project.security_level or "standard",
        "base_url": project.base_url,
        "criticality": project.criticality or "medium",
        "notify_email_default": bool(project.notify_email_default),
        "notify_in_app_default": bool(project.notify_in_app_default),
        "auto_scan_on_push": bool(getattr(project, "auto_scan_on_push", False)),
        "auto_scan_branch": getattr(project, "auto_scan_branch", None)
        or (monitored[0] if monitored else None)
        or project.github_default_branch,
        "monitored_branches": monitored,
        "sla_critical_days": getattr(project, "sla_critical_days", 7) or 7,
        "sla_high_days": getattr(project, "sla_high_days", 14) or 14,
        "sla_medium_days": getattr(project, "sla_medium_days", 30) or 30,
        "sla_low_days": getattr(project, "sla_low_days", 90) or 90,
        "require_suppression_approval": bool(getattr(project, "require_suppression_approval", False)),
        "allow_developer_scans": flags["allow_developer_scans"],
        "owner_github_connected": flags["owner_github_connected"],
        "owner_github_needs_reauth": flags["owner_github_needs_reauth"],
        "can_trigger_scan": flags["can_trigger_scan"],
        "scan_block_reason": flags["scan_block_reason"],
        "scan_options": opts,
        "created_at": project.created_at,
        "updated_at": project.updated_at,
    }
    if my_role is not None:
        data["my_role"] = my_role
    if my_invite_status is not None:
        data["my_invite_status"] = my_invite_status
    return data


def _sanitize_scan_options(data: dict | None) -> dict:
    default = {
        "engines": list(ALL_ENGINES),
        "path_excludes": ["node_modules/**", "vendor/**", "dist/**"],
        "fail_severity": "off",
        "scan_mode": "rules_plus_ai",
        "scan_scope": "full",
    }
    if not isinstance(data, dict):
        return default
    allowed = set(ALL_ENGINES)
    engines = [e for e in (data.get("engines") or default["engines"]) if e in allowed]
    if not engines:
        engines = list(DEFAULT_ENGINES)
    excludes: list[str] = []
    for item in data.get("path_excludes") or default["path_excludes"]:
        cleaned = str(item or "").strip()[:128]
        if cleaned:
            excludes.append(cleaned)
    excludes = excludes[:40]
    fail = (data.get("fail_severity") or "off").strip().lower()
    if fail not in {"off", "critical", "high", "medium"}:
        fail = "off"
    mode = (data.get("scan_mode") or "rules_plus_ai").strip().lower()
    if mode not in {"rules_only", "rules_plus_ai"}:
        mode = "rules_plus_ai"
    scope = (data.get("scan_scope") or "full").strip().lower()
    if scope not in {"full", "changed"}:
        scope = "full"
    return {
        "engines": engines,
        "path_excludes": excludes,
        "fail_severity": fail,
        "scan_mode": mode,
        "scan_scope": scope,
    }


def project_scan_options(project: ProjectView | Any) -> dict:
    """Saved Advanced defaults for this project (engines, excludes, gates, mode)."""
    if hasattr(project, "engines") and isinstance(getattr(project, "engines", None), list):
        return _sanitize_scan_options(
            {
                "engines": project.engines,
                "path_excludes": getattr(project, "path_excludes", None),
                "fail_severity": getattr(project, "fail_severity", None),
                "scan_mode": getattr(project, "scan_mode", None),
                "scan_scope": getattr(project, "scan_scope", None),
            }
        )
    raw = getattr(project, "scan_options_json", None)
    if not raw:
        return _sanitize_scan_options(None)
    try:
        data = json.loads(raw)
        return _sanitize_scan_options(data if isinstance(data, dict) else None)
    except json.JSONDecodeError:
        return _sanitize_scan_options(None)


def set_project_scan_options(
    project: ProjectView | Any,
    *,
    engines: list[str] | None = None,
    path_excludes: list[str] | None = None,
    fail_severity: str | None = None,
    scan_mode: str | None = None,
    scan_scope: str | None = None,
) -> dict:
    current = project_scan_options(project)
    allowed = set(ALL_ENGINES)
    if engines is not None:
        chosen = [e for e in engines if e in allowed]
        if not chosen:
            raise HTTPException(status_code=400, detail="Select at least one scan engine.")
        current["engines"] = chosen
    if path_excludes is not None:
        excludes: list[str] = []
        for item in path_excludes:
            cleaned = str(item or "").strip()[:128]
            if cleaned:
                excludes.append(cleaned)
        current["path_excludes"] = excludes[:40]
    if fail_severity is not None:
        fail = fail_severity.strip().lower()
        if fail not in {"off", "critical", "high", "medium"}:
            raise HTTPException(status_code=400, detail="Invalid fail_severity.")
        current["fail_severity"] = fail
    if scan_mode is not None:
        mode = scan_mode.strip().lower()
        if mode not in {"rules_only", "rules_plus_ai"}:
            raise HTTPException(status_code=400, detail="Invalid scan_mode.")
        current["scan_mode"] = mode
    if scan_scope is not None:
        scope = scan_scope.strip().lower()
        if scope not in {"full", "changed"}:
            raise HTTPException(status_code=400, detail="Invalid scan_scope.")
        current["scan_scope"] = scope
    return current


def _progress(scan: ScanView | Any) -> dict | None:
    if isinstance(getattr(scan, "progress", None), dict):
        return scan.progress
    if not getattr(scan, "progress_json", None):
        return None
    try:
        return json.loads(scan.progress_json)
    except json.JSONDecodeError:
        return None


def _git_history(scan: ScanView | Any) -> list:
    if isinstance(getattr(scan, "git_history", None), list):
        return scan.git_history
    if not getattr(scan, "git_history_json", None):
        return []
    try:
        data = json.loads(scan.git_history_json)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def public_scan(scan: ScanView | Any, project_name: str | None = None) -> dict:
    summary = dict(scan.summary) if isinstance(getattr(scan, "summary", None), dict) else None
    if summary is None and getattr(scan, "summary_json", None):
        try:
            summary = json.loads(scan.summary_json)
        except json.JSONDecodeError:
            summary = None

    risk = dict(scan.risk_summary) if isinstance(getattr(scan, "risk_summary", None), dict) else None
    if risk is None and getattr(scan, "risk_summary_json", None):
        try:
            risk = json.loads(scan.risk_summary_json)
        except json.JSONDecodeError:
            risk = None

    if summary is None and risk is not None:
        summary = {
            "max_risk": risk.get("max_risk"),
            "findings_count": risk.get("open_findings"),
            "by_severity": risk.get("by_severity"),
        }
    elif risk is None and summary is not None:
        risk = {
            "max_risk": summary.get("max_risk"),
            "open_findings": summary.get("findings_count"),
            "by_severity": summary.get("by_severity"),
        }

    return {
        "id": scan.id,
        "project_id": scan.project_id,
        "project_name": project_name,
        "target": scan.target,
        "source": scan.source,
        "status": scan.status,
        "security_level": scan.security_level or "standard",
        "scan_mode": scan.scan_mode or "rules_only",
        "scan_scope": getattr(scan, "scan_scope", None) or "full",
        "ref": scan.ref,
        "commit_sha": scan.commit_sha,
        "commit_short": (scan.commit_short or (scan.commit_sha or "")[:7] or None)
        and (scan.commit_short or scan.commit_sha or "")[:7],
        "commit_message": scan.commit_message,
        "commit_author": scan.commit_author,
        "git_history": _git_history(scan),
        "share_token": scan.share_token,
        "shared": bool(scan.share_token),
        "progress": _progress(scan),
        "eta_seconds": scan.eta_seconds,
        "error_message": scan.error_message,
        "summary": summary,
        "risk_summary": risk,
        "notify_email": bool(scan.notify_email),
        "notify_in_app": bool(scan.notify_in_app),
        "cancel_requested": bool(getattr(scan, "cancel_requested", False)),
        "options": _scan_options(scan),
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "created_at": scan.created_at,
    }


def _scan_options(scan: ScanView | Any) -> dict:
    if hasattr(scan, "engines") and isinstance(getattr(scan, "engines", None), list):
        return {
            "engines": list(scan.engines),
            "path_excludes": list(getattr(scan, "path_excludes", None) or []),
            "fail_severity": getattr(scan, "fail_severity", None) or "off",
        }
    raw = getattr(scan, "options_json", None)
    if not raw:
        return {
            "engines": list(ALL_ENGINES),
            "path_excludes": [],
            "fail_severity": "off",
        }
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def public_finding(finding: FindingView | Any) -> dict:
    countermeasures = getattr(finding, "countermeasures", None)
    if countermeasures is None and getattr(finding, "countermeasures_json", None):
        try:
            countermeasures = json.loads(finding.countermeasures_json)
        except json.JSONDecodeError:
            countermeasures = None

    matched_engines = getattr(finding, "matched_engines", None)
    if not isinstance(matched_engines, list) or not matched_engines:
        matched_engines = [finding.engine] if getattr(finding, "engine", None) else ["unknown"]

    return {
        "id": finding.id,
        "scan_id": finding.scan_id,
        "engine": finding.engine,
        "rule_id": finding.rule_id,
        "vuln_family": finding.vuln_family,
        "category": getattr(finding, "category", finding.vuln_family),
        "cwe": finding.cwe,
        "owasp_category": finding.owasp_category,
        "owasp": finding.owasp_category,
        "severity": finding.severity,
        "title": finding.title,
        "message": finding.message,
        "description": getattr(finding, "description", finding.message or ""),
        "file_path": public_repo_path(finding.file_path),
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "line_number": getattr(finding, "line_number", finding.line_start or 0),
        "snippet": finding.snippet,
        "code_snippet": getattr(finding, "code_snippet", finding.snippet),
        "risk_score": finding.risk_score,
        "status": finding.status,
        "fingerprint": finding.fingerprint,
        "ai_verdict": finding.ai_verdict,
        "ai_rationale": finding.ai_rationale,
        "countermeasures": countermeasures,
        "countermeasure": getattr(finding, "countermeasure", None),
        "created_at": finding.created_at,
        "is_suppressed": getattr(finding, "is_suppressed", finding.status == "false_positive"),
        "cve_id": getattr(finding, "cve_id", None),
        "matched_engines": matched_engines,
        "engine_count": int(getattr(finding, "engine_count", None) or len(matched_engines)),
        "confidence_level": getattr(finding, "confidence_level", "medium"),
        "epss_score": getattr(finding, "epss_score", None),
        "epss_percentile": getattr(finding, "epss_percentile", None),
        "is_kev": bool(getattr(finding, "is_kev", False)),
        "kev_due_date": getattr(finding, "kev_due_date", None),
        "effective_priority_score": float(getattr(finding, "effective_priority_score", 0.0) or 0.0),
        "sla_due_at": ensure_utc(getattr(finding, "sla_due_at", None)),
        "sla_breached": (
            (utcnow() > ensure_utc(finding.sla_due_at))
            if getattr(finding, "sla_due_at", None) and finding.status in ("open", "triage")
            else False
        ),
        "remediation_pr_url": getattr(finding, "remediation_pr_url", None),
        "remediation_pr_number": getattr(finding, "remediation_pr_number", None),
        "remediation_branch": getattr(finding, "remediation_branch", None),
        "remediation_pr_state": getattr(finding, "remediation_pr_state", None),
        "remediation_created_at": ensure_utc(getattr(finding, "remediation_created_at", None)),
    }


def get_project_role(db: Session, user: Any, project: ProjectView | Any) -> str | None:
    if project.owner_user_id == user.id:
        return "owner"
    member = get_project_member(db, project.id, user.id)
    if not member or member.invite_status != "accepted":
        return None
    return member.role


def get_project_with_role(
    db: Session,
    user: Any,
    project_id: str,
    *,
    allowed_roles: set[str] | None = None,
    require_write: bool = False,
) -> tuple[ProjectView, str]:
    project = get_project(db, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    role = get_project_role(db, user, project)
    if role is None:
        raise HTTPException(status_code=404, detail="Project not found.")

    if require_write and role == "auditor":
        raise HTTPException(status_code=403, detail="Auditor role has read-only access.")

    if allowed_roles is not None and role not in allowed_roles:
        raise HTTPException(status_code=403, detail=f"Role '{role}' is not authorized for this action.")

    return project, role


def get_owned_project(
    db: Session,
    user: Any,
    project_id: str,
    *,
    require_write: bool = False,
    allowed_roles: set[str] | None = None,
) -> ProjectView:
    project, _ = get_project_with_role(
        db,
        user,
        project_id,
        allowed_roles=allowed_roles,
        require_write=require_write,
    )
    return project


def get_owned_scan(
    db: Session,
    user: Any,
    scan_id: str,
    *,
    require_write: bool = False,
    allowed_roles: set[str] | None = None,
) -> tuple[ScanView, ProjectView]:
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    project = get_owned_project(
        db,
        user,
        scan.project_id,
        require_write=require_write,
        allowed_roles=allowed_roles,
    )
    return scan, project


def expire_stale_suppressions(db: Session, project_id: str) -> int:
    """Append 'expired' versions for timed-out suppressions and reopen affected findings."""
    now = utcnow()
    rows = list_suppressions(db, project_id, status_filter="approved")
    expired_fps: set[str] = set()
    for row in rows:
        exp = ensure_utc(row.expires_at)
        if exp and exp < now:
            upsert_suppression(
                db,
                project_id=project_id,
                fingerprint=row.fingerprint,
                reason=row.reason,
                created_by_user_id=row.created_by_user_id,
                status="expired",
                suppression_type=row.suppression_type,
                justification=row.justification,
                requested_by_user_id=row.requested_by_user_id,
                reviewed_by_user_id=row.reviewed_by_user_id,
                reviewed_at=row.reviewed_at,
                expires_at=row.expires_at,
                suppression_id=row.id,
                commit=False,
            )
            if row.fingerprint:
                expired_fps.add(row.fingerprint)

    if expired_fps:
        scans = list_scans_v2(db, project_id=project_id, limit=500)
        for s in scans:
            for f in list_scan_findings(db, s.id, status_filter="false_positive"):
                if f.fingerprint in expired_fps:
                    append_finding_workflow(
                        db,
                        f.id,
                        status="open",
                        reason="suppression_expired",
                        commit=False,
                    )
        db.commit()

    return len(expired_fps)


def list_projects(db: Session, user: Any) -> list[ProjectView]:
    proj_ids = _accessible_project_ids(db, user)
    return list_projects_v2(db, ids=proj_ids)


def list_projects_with_roles(db: Session, user: Any) -> list[tuple[ProjectView, str, str]]:
    """Return `(project, role, invite_status)` for owned + accepted shared projects."""
    projects = list_projects(db, user)
    if not projects:
        return []
    member_rows = db.execute(
        text(
            "SELECT project_id, role, invite_status FROM v_project_members_current "
            "WHERE user_id = :uid AND invite_status = 'accepted'"
        ),
        {"uid": user.id},
    ).mappings().all()
    members = {r["project_id"]: r for r in member_rows}
    out: list[tuple[ProjectView, str, str]] = []
    for p in projects:
        if p.owner_user_id == user.id:
            out.append((p, "owner", "accepted"))
        else:
            m = members.get(p.id)
            out.append((p, m["role"] if m else "developer", m["invite_status"] if m else "accepted"))
    return out


def _webhook_callback_url() -> str:
    return f"{PUBLIC_APP_URL.rstrip('/')}/webhooks/github"


def sync_project_webhook(db: Session, user: Any, project: ProjectView) -> tuple[int | None, str | None, bool]:
    """Compute desired GitHub webhook state and persist via repo-link version."""
    want = bool(project.auto_scan_on_push) and bool(project.github_repo_full_name)
    full_name = project.github_repo_full_name or ""
    hook_id = getattr(project, "github_webhook_id", None)

    if not want:
        if hook_id and full_name:
            try:
                github_svc.delete_repo_webhook(db, user, full_name=full_name, hook_id=int(hook_id))
            except Exception as exc:
                logger.warning("webhook delete failed: %s", str(exc)[:200])
        return None, None, True

    secret = secrets.token_urlsafe(32)
    try:
        new_id = github_svc.create_repo_push_webhook(
            db,
            user,
            full_name=full_name,
            secret=secret,
            webhook_url=_webhook_callback_url(),
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("webhook create failed: %s", str(exc)[:200])
        raise HTTPException(status_code=400, detail="Could not register GitHub push webhook.") from exc

    if hook_id and int(hook_id) != int(new_id) and full_name:
        try:
            github_svc.delete_repo_webhook(db, user, full_name=full_name, hook_id=int(hook_id))
        except Exception as exc:
            logger.debug("Previous GitHub webhook cleanup skipped: %s", exc)

    return int(new_id), encrypt_secret(secret), False


def create_project(
    db: Session,
    user: Any,
    *,
    name: str,
    description: str = "",
    github_repo_id: int | None = None,
    security_level: str = "strict",
    auto_scan_on_push: bool = False,
    auto_scan_branch: str | None = None,
    monitored_branches: list[str] | None = None,
    allow_developer_scans: bool = False,
) -> ProjectView:
    level = security_level if security_level in {"basic", "standard", "strict"} else "strict"
    gh_id = None
    gh_full = None
    gh_branch = None
    gh_url = None
    if github_repo_id is not None:
        repo = github_svc.verify_owned_repo(db, user, github_repo_id)
        gh_id = int(repo["id"])
        gh_full = repo["full_name"]
        gh_branch = repo.get("default_branch")
        gh_url = repo.get("html_url")

    branch = (auto_scan_branch or "").strip() or gh_branch
    branches = _normalize_branches(monitored_branches, fallback=branch)
    primary_branch = branches[0] if branches else branch
    if auto_scan_on_push and not gh_full:
        raise HTTPException(status_code=400, detail="Auto-scan on push requires a linked GitHub repository.")

    project = create_project_v2(
        db,
        owner_user_id=user.id,
        name=name.strip(),
        description=(description or "").strip(),
        security_level=level,
        allow_developer_scans=bool(allow_developer_scans),
        github_repo_id=gh_id,
        github_repo_full_name=gh_full,
        github_default_branch=gh_branch,
        github_html_url=gh_url,
        auto_scan_on_push=bool(auto_scan_on_push),
        auto_scan_branch=primary_branch,
        monitored_branches=branches,
        commit=True,
    )
    if project.auto_scan_on_push:
        hook_id, hook_sec, _ = sync_project_webhook(db, user, project)
        if hook_id is not None:
            project = append_project_repo_link(
                db,
                project.id,
                actor_user_id=user.id,
                github_webhook_id=hook_id,
                github_webhook_secret=hook_sec,
                reason="project_webhook_registered",
                commit=True,
            )
    return project


def update_project(
    db: Session,
    user: Any,
    project_id: str,
    *,
    name: str | None = None,
    description: str | None = None,
    github_repo_id: int | None = None,
    clear_github: bool = False,
    security_level: str | None = None,
    base_url: str | None = None,
    criticality: str | None = None,
    notify_email_default: bool | None = None,
    notify_in_app_default: bool | None = None,
    auto_scan_on_push: bool | None = None,
    auto_scan_branch: str | None = None,
    monitored_branches: list[str] | None = None,
    scan_options: dict | None = None,
    sla_critical_days: int | None = None,
    sla_high_days: int | None = None,
    sla_medium_days: int | None = None,
    sla_low_days: int | None = None,
    require_suppression_approval: bool | None = None,
    allow_developer_scans: bool | None = None,
) -> ProjectView:
    project, role = get_project_with_role(
        db, user, project_id, allowed_roles={"owner", "security_lead"}, require_write=True
    )
    governance_fields_touched = (
        sla_critical_days is not None
        or sla_high_days is not None
        or sla_medium_days is not None
        or sla_low_days is not None
        or require_suppression_approval is not None
        or allow_developer_scans is not None
    )
    if governance_fields_touched and role != "owner":
        raise HTTPException(
            status_code=403,
            detail="Only the project owner can modify governance, SLA, or collaborator scan policies.",
        )

    if security_level is not None and security_level not in {"basic", "standard", "strict"}:
        raise HTTPException(status_code=400, detail="Invalid security_level.")
    cleaned_base_url: str | None = None
    clear_base = False
    if base_url is not None:
        if role != "owner":
            raise HTTPException(
                status_code=403,
                detail="Only the project owner can configure the live DAST target URL.",
            )
        raw_base = base_url.strip()
        if raw_base:
            try:
                cleaned_base_url = validate_dast_target_url(raw_base)
            except DastTargetBlockedError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            clear_base = True
    if criticality is not None and criticality not in {"low", "medium", "high"}:
        raise HTTPException(status_code=400, detail="Invalid criticality.")

    new_scan_opts = None
    if scan_options is not None:
        if not isinstance(scan_options, dict):
            raise HTTPException(status_code=400, detail="Invalid scan_options.")
        new_scan_opts = set_project_scan_options(
            project,
            engines=scan_options.get("engines"),
            path_excludes=scan_options.get("path_excludes"),
            fail_severity=scan_options.get("fail_severity"),
            scan_mode=scan_options.get("scan_mode"),
            scan_scope=scan_options.get("scan_scope"),
        )

    config_touched = any(
        x is not None
        for x in (
            name,
            description,
            security_level,
            base_url,
            criticality,
            notify_email_default,
            notify_in_app_default,
            sla_critical_days,
            sla_high_days,
            sla_medium_days,
            sla_low_days,
            require_suppression_approval,
            allow_developer_scans,
            scan_options,
        )
    )
    if config_touched:
        updated_cfg = append_project_config(
            db,
            project.id,
            actor_user_id=user.id,
            name=name.strip() if name is not None else None,
            description=description.strip() if description is not None else None,
            security_level=security_level,
            criticality=criticality,
            base_url=cleaned_base_url,
            clear_base_url=clear_base,
            notify_email_default=notify_email_default,
            notify_in_app_default=notify_in_app_default,
            sla_critical_days=max(1, int(sla_critical_days)) if sla_critical_days is not None else None,
            sla_high_days=max(1, int(sla_high_days)) if sla_high_days is not None else None,
            sla_medium_days=max(1, int(sla_medium_days)) if sla_medium_days is not None else None,
            sla_low_days=max(1, int(sla_low_days)) if sla_low_days is not None else None,
            require_suppression_approval=require_suppression_approval,
            allow_developer_scans=allow_developer_scans,
            scan_mode=new_scan_opts.get("scan_mode") if new_scan_opts else None,
            scan_scope=new_scan_opts.get("scan_scope") if new_scan_opts else None,
            fail_severity=new_scan_opts.get("fail_severity") if new_scan_opts else None,
            engines=new_scan_opts.get("engines") if new_scan_opts else None,
            path_excludes=new_scan_opts.get("path_excludes") if new_scan_opts else None,
            commit=False,
        )
        if updated_cfg is not None:
            project = updated_cfg

    repo_changed = False
    next_gh_id: int | None = None
    next_gh_full: str | None = None
    next_gh_def: str | None = None
    next_gh_url: str | None = None
    next_auto_push = project.auto_scan_on_push if auto_scan_on_push is None else bool(auto_scan_on_push)
    next_auto_branch = auto_scan_branch.strip() or None if auto_scan_branch is not None else project.auto_scan_branch
    next_branches: list[str] | None = None
    clear_hook = False
    is_unlinked = False

    if monitored_branches is not None:
        next_branches = _normalize_branches(
            monitored_branches,
            fallback=next_auto_branch or project.github_default_branch,
        )
        if next_branches and auto_scan_branch is None:
            next_auto_branch = next_branches[0]
    elif auto_scan_branch is not None:
        existing_branches = project_monitored_branches(project)
        clean_b = auto_scan_branch.strip()
        if clean_b and clean_b not in existing_branches:
            next_branches = _normalize_branches([clean_b, *existing_branches])

    if clear_github:
        if project.owner_user_id != user.id:
            raise HTTPException(
                status_code=403,
                detail="Only the project owner can unlink the project's GitHub repository.",
            )
        if project.github_webhook_id and project.github_repo_full_name:
            try:
                github_svc.delete_repo_webhook(
                    db, user, full_name=project.github_repo_full_name, hook_id=int(project.github_webhook_id)
                )
            except Exception as exc:
                logger.debug("GitHub webhook cleanup on unlink skipped: %s", exc)
        is_unlinked = True
        next_auto_push = False
        next_auto_branch = None
        clear_hook = True
        repo_changed = True
    elif github_repo_id is not None:
        if project.owner_user_id != user.id:
            raise HTTPException(
                status_code=403,
                detail="Only the project owner can link or change the project's GitHub repository.",
            )
        if project.github_webhook_id and project.github_repo_full_name:
            try:
                github_svc.delete_repo_webhook(
                    db, user, full_name=project.github_repo_full_name, hook_id=int(project.github_webhook_id)
                )
            except Exception as exc:
                logger.debug("Old GitHub webhook teardown skipped: %s", exc)
            clear_hook = True
        repo = github_svc.verify_owned_repo(db, user, github_repo_id)
        next_gh_id = int(repo["id"])
        next_gh_full = repo["full_name"]
        next_gh_def = repo.get("default_branch")
        next_gh_url = repo.get("html_url")
        if not next_auto_branch:
            next_auto_branch = next_gh_def
        repo_changed = True

    effective_full_name = None if is_unlinked else (next_gh_full or project.github_repo_full_name)
    effective_def_branch = None if is_unlinked else (next_gh_def or project.github_default_branch)
    if not next_auto_branch and effective_def_branch:
        next_auto_branch = effective_def_branch
    if next_auto_push and not effective_full_name:
        raise HTTPException(status_code=400, detail="Auto-scan on push requires a linked GitHub repository.")

    repo_touched = (
        repo_changed
        or auto_scan_on_push is not None
        or auto_scan_branch is not None
        or monitored_branches is not None
    )
    if repo_touched:
        project = append_project_repo_link(
            db,
            project.id,
            actor_user_id=user.id,
            github_repo_id=next_gh_id,
            github_repo_full_name=next_gh_full,
            github_default_branch=next_gh_def,
            github_html_url=next_gh_url,
            auto_scan_on_push=next_auto_push,
            auto_scan_branch=next_auto_branch,
            monitored_branches=next_branches,
            clear_webhook=clear_hook,
            is_unlinked=is_unlinked,
            commit=False,
        )
        if auto_scan_on_push is not None or auto_scan_branch is not None or repo_changed:
            hook_id, hook_sec, should_clear = sync_project_webhook(
                db, github_svc.resolve_repo_owner_user(db, user, project), project
            )
            project = append_project_repo_link(
                db,
                project.id,
                actor_user_id=user.id,
                github_webhook_id=hook_id,
                github_webhook_secret=hook_sec,
                clear_webhook=should_clear,
                reason="project_webhook_synced",
                commit=False,
            )

    db.commit()
    return get_project(db, project.id) or project


def delete_project(db: Session, user: Any, project_id: str) -> None:
    """Append tombstone versions instead of SQL DELETE."""
    project = get_owned_project(db, user, project_id, allowed_roles={"owner"}, require_write=True)
    if project.github_webhook_id and project.github_repo_full_name:
        try:
            github_svc.delete_repo_webhook(
                db, user, full_name=project.github_repo_full_name, hook_id=int(project.github_webhook_id)
            )
        except Exception as exc:
            logger.debug("GitHub webhook teardown on delete skipped: %s", exc)
    for m in list_project_members_v2(db, project.id):
        upsert_project_membership(
            db,
            project_id=project.id,
            user_id=m.user_id,
            role=m.role,
            invite_status="declined",
            actor_user_id=user.id,
            is_removed=True,
            reason="project_deleted",
            commit=False,
        )
    for s in list_suppressions(db, project.id):
        upsert_suppression(
            db,
            project_id=project.id,
            fingerprint=s.fingerprint,
            reason=s.reason,
            created_by_user_id=s.created_by_user_id,
            status="deleted",
            suppression_type=s.suppression_type,
            justification=s.justification,
            is_tombstone=True,
            actor_user_id=user.id,
            suppression_id=s.id,
            commit=False,
        )
    for sc in list_scans_v2(db, project_id=project.id, limit=500):
        append_scan_state(
            db,
            sc.id,
            status="deleted",
            actor_user_id=user.id,
            reason="project_deleted",
            commit=False,
        )
    append_project_config(
        db,
        project.id,
        actor_user_id=user.id,
        is_tombstone=True,
        reason="project_deleted",
        commit=True,
    )


def list_scans(
    db: Session,
    user: Any,
    *,
    project_id: str | None = None,
    branch: str | None = None,
    limit: int = 50,
) -> list[tuple[ScanView, str]]:
    accessible_ids = _accessible_project_ids(db, user)
    if project_id:
        if project_id not in accessible_ids:
            return []
        target_ids = [project_id]
    else:
        target_ids = accessible_ids
    if not target_ids:
        return []
    proj_map = {p.id: p.name for p in list_projects_v2(db, ids=target_ids)}
    scans = list_scans_v2(
        db,
        project_ids=target_ids,
        branch=branch.strip() if (branch and branch.strip().lower() != "all") else None,
        limit=min(max(limit, 1), 100),
    )
    return [(s, proj_map.get(s.project_id, "Project")) for s in scans if s.status != "deleted"]


def list_findings(
    db: Session,
    user: Any,
    scan_id: str,
    *,
    is_kev: bool | None = None,
    min_epss: float | None = None,
    min_engines: int | None = None,
    category: str | None = None,
    sort_by: str = "priority",
) -> list[FindingView]:
    _scan, project = get_owned_scan(db, user, scan_id)
    expire_stale_suppressions(db, project.id)
    return list_scan_findings(
        db,
        scan_id,
        is_kev=is_kev,
        min_epss=min_epss,
        min_engines=min_engines,
        category=category,
        sort_by=sort_by,
    )


def get_scan_sbom(db: Session, user: Any, project_id: str, scan_id: str) -> SbomView:
    project = get_owned_project(db, user, project_id)
    scan, scan_proj = get_owned_scan(db, user, scan_id)
    if scan_proj.id != project.id:
        raise HTTPException(status_code=404, detail="Scan not found in this project.")
    artifact = get_latest_sbom(db, scan.id)
    if not artifact or artifact.project_id != project.id:
        raise HTTPException(status_code=404, detail="SBOM artifact not found for this scan.")
    return artifact


def public_scan_sbom(artifact: SbomView | Any) -> dict:
    sbom_dict = artifact.sbom if isinstance(getattr(artifact, "sbom", None), dict) else {}
    analyzed = analyze_cyclonedx_sbom(sbom_dict)
    return {
        "id": artifact.id,
        "scan_id": artifact.scan_id,
        "project_id": artifact.project_id,
        "spec_version": artifact.spec_version,
        "component_count": artifact.component_count,
        "policy_violations_count": artifact.policy_violations_count,
        "license_summary": getattr(artifact, "license_summary", None) or analyzed.license_summary,
        "components": analyzed.components,
        "created_at": artifact.created_at,
    }


def ensure_share_token(db: Session, user: Any, scan_id: str) -> ScanView:
    scan, _project = get_owned_scan(db, user, scan_id)
    if scan.status not in {"completed", "failed"}:
        raise HTTPException(status_code=400, detail="Share is available after the scan finishes.")
    if not scan.share_token:
        updated = append_scan_share(
            db,
            scan.id,
            share_token=secrets.token_urlsafe(24),
            is_revoked=False,
            actor_user_id=user.id,
            commit=True,
        )
        return updated or scan
    return scan


def revoke_share_token(db: Session, user: Any, scan_id: str) -> ScanView:
    scan, _project = get_owned_scan(db, user, scan_id)
    updated = append_scan_share(
        db,
        scan.id,
        share_token=None,
        is_revoked=True,
        actor_user_id=user.id,
        commit=True,
    )
    return updated or scan


def get_shared_report(db: Session, token: str) -> dict:
    scan = get_scan_by_share_token(db, token)
    if not scan or scan.status == "deleted":
        raise HTTPException(status_code=404, detail="Shared report not found.")
    project = get_project(db, scan.project_id)
    findings = list_scan_findings(db, scan.id, sort_by="priority")
    return {
        "scan": public_scan(scan, project.name if project else None),
        "project": {
            "name": project.name if project else "Project",
            "github_repo_full_name": project.github_repo_full_name if project else None,
            "github_html_url": project.github_html_url if project else None,
        },
        "items": [public_finding(f) for f in findings],
        "total": len(findings),
    }


def create_scan(
    db: Session,
    user: Any,
    project_id: str,
    *,
    target: str | None = None,
    security_level: str | None = None,
    scan_mode: str | None = None,
    scan_scope: str | None = None,
    notify_email: bool | None = None,
    notify_in_app: bool | None = None,
    ref: str | None = None,
    source: str | None = None,
    commit_sha: str | None = None,
    commit_message: str | None = None,
    commit_author: str | None = None,
    engines: list[str] | None = None,
    path_excludes: list[str] | None = None,
    fail_severity: str | None = None,
    enforce_quota: bool = True,
) -> ScanView:
    project, actor_role = get_project_with_role(db, user, project_id, require_write=True)
    if actor_role == "developer" and not bool(getattr(project, "allow_developer_scans", False)):
        raise HTTPException(
            status_code=403,
            detail="Only project owners and security leads can start scans unless developer scans are enabled in Governance.",
        )

    clean_ref_arg: str | None = None
    if ref is not None and str(ref).strip():
        try:
            clean_ref_arg = validate_git_ref(str(ref))
        except CloneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    resolved_source = (source or "").strip() or "manual"
    raw_target = (target or "").strip()
    if project.github_repo_full_name:
        if raw_target and raw_target.lower() != project.github_repo_full_name.lower():
            raise HTTPException(
                status_code=400,
                detail="Scan target must match the project's linked GitHub repository.",
            )
        resolved_target = project.github_repo_full_name
        if resolved_source != "github_push":
            resolved_source = "github_repo"
    else:
        if actor_role != "owner":
            raise HTTPException(
                status_code=403,
                detail="Link a GitHub repository owned by the project owner before team collaborators can run scans.",
            )
        resolved_target = raw_target
    if not resolved_target:
        raise HTTPException(status_code=400, detail="Scan target is required when the project has no linked repository.")

    if resolved_source in {"github_repo", "github_push"} and project.github_repo_id is not None:
        repo_owner = github_svc.resolve_repo_owner_user(db, user, project)
        is_shared_member = repo_owner.id != user.id
        owner_conn = github_svc.active_connection(db, repo_owner)
        if owner_conn is None and (is_shared_member or (APP_ENV != "test" and resolved_source != "github_push")):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Project owner must connect GitHub before team collaborators can scan this repository."
                    if is_shared_member
                    else "Connect GitHub before scanning this linked repository."
                ),
            )
        if owner_conn is not None and bool(getattr(owner_conn, "needs_reauth", False)):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Project owner must reconnect GitHub before team scans can run on this repository."
                    if is_shared_member
                    else "GitHub authorization expired — reconnect GitHub before scanning."
                ),
            )
        if APP_ENV != "test" and enforce_quota and resolved_source != "github_push":
            try:
                github_svc.verify_owned_repo(db, repo_owner, int(project.github_repo_id))
            except HTTPException as exc:
                if is_shared_member:
                    raise HTTPException(
                        status_code=exc.status_code,
                        detail="Project owner's GitHub authorization for this repository is missing or expired.",
                    ) from exc
                raise

    if enforce_quota and APP_ENV != "test":
        active = int(
            db.execute(
                text(
                    "SELECT COUNT(*) FROM v_scans_current "
                    "WHERE created_by_user_id = :uid AND status IN ('queued', 'running')"
                ),
                {"uid": user.id},
            ).scalar()
            or 0
        )
        if active >= SCAN_CONCURRENT_LIMIT:
            raise HTTPException(
                status_code=429,
                detail=f"Too many scans in progress (limit {SCAN_CONCURRENT_LIMIT}). Wait for one to finish.",
            )
        project_active = int(
            db.execute(
                text(
                    "SELECT COUNT(*) FROM v_scans_current "
                    "WHERE project_id = :pid AND status IN ('queued', 'running')"
                ),
                {"pid": project.id},
            ).scalar()
            or 0
        )
        project_cap = max(SCAN_CONCURRENT_LIMIT * 2, 4)
        if project_active >= project_cap:
            raise HTTPException(
                status_code=429,
                detail=f"Project has too many scans running concurrently (limit {project_cap}).",
            )
        try:
            rate_limiter.check(f"scan:{user.id}", SCAN_RATE_LIMIT, SCAN_RATE_WINDOW_SECONDS)
            rate_limiter.check(f"scan_proj:{project.id}", SCAN_RATE_LIMIT * 2, SCAN_RATE_WINDOW_SECONDS)
        except HTTPException:
            raise HTTPException(
                status_code=429,
                detail=f"Scan rate limit reached ({SCAN_RATE_LIMIT} per hour). Try again later.",
            ) from None

    active_ref_target = clean_ref_arg or project.github_default_branch
    if resolved_source != "github_push":
        if active_ref_target:
            dup = db.execute(
                text(
                    "SELECT id FROM v_scans_current "
                    "WHERE project_id = :pid AND status IN ('queued', 'running') AND ref = :ref LIMIT 1"
                ),
                {"pid": project.id, "ref": active_ref_target},
            ).scalar()
        else:
            dup = db.execute(
                text(
                    "SELECT id FROM v_scans_current "
                    "WHERE project_id = :pid AND status IN ('queued', 'running') AND ref IS NULL LIMIT 1"
                ),
                {"pid": project.id},
            ).scalar()
        if dup:
            label = active_ref_target or "default branch"
            raise HTTPException(status_code=409, detail=f"A scan for '{label}' is already in progress.")

    level = security_level or project.security_level or "strict"
    if level not in {"basic", "standard", "strict"}:
        raise HTTPException(status_code=400, detail="Invalid security_level.")
    saved = project_scan_options(project)
    mode = scan_mode if scan_mode is not None else (saved.get("scan_mode") or "rules_plus_ai")
    if mode not in {"rules_only", "rules_plus_ai"}:
        raise HTTPException(status_code=400, detail="Invalid scan_mode.")
    scope = (scan_scope if scan_scope is not None else (saved.get("scan_scope") or "full")).strip().lower()
    if scope not in {"full", "changed"}:
        raise HTTPException(status_code=400, detail="Invalid scan_scope.")
    if scope == "changed" and resolved_source not in {"github_repo", "github_push"}:
        raise HTTPException(status_code=400, detail="Changed-files scans require a linked GitHub repository.")

    allowed_engines = set(ALL_ENGINES)
    if engines is None:
        chosen = [e for e in saved["engines"] if e in allowed_engines] or list(DEFAULT_ENGINES)
    else:
        chosen = [e for e in engines if e in allowed_engines]
        if not chosen:
            raise HTTPException(status_code=400, detail="Select at least one scan engine.")
    excludes = []
    exclude_src = path_excludes if path_excludes is not None else saved.get("path_excludes") or []
    for item in exclude_src:
        cleaned = str(item or "").strip()[:128]
        if cleaned:
            excludes.append(cleaned)
    excludes = excludes[:40]

    fail = (fail_severity if fail_severity is not None else saved.get("fail_severity") or "off").strip().lower()
    if fail not in {"off", "critical", "high", "medium"}:
        raise HTTPException(status_code=400, detail="Invalid fail_severity.")

    sha = (commit_sha or "").strip() or None
    short = sha[:7] if sha else None

    eta = estimate_eta_seconds(
        security_level=level,
        scan_mode=mode,
        has_github=bool(project.github_repo_full_name),
        engines=chosen,
    )
    init_progress = {
        "phase": "queued",
        "label": "Getting ready…",
        "percent": 0,
        "eta_remaining_seconds": eta,
        "eta_initial_seconds": eta,
        "logs": [{"t": utcnow().isoformat(), "msg": "Scan queued…"}],
        "findings_so_far": 0,
    }
    scan = create_scan_v2(
        db,
        project_id=project.id,
        created_by_user_id=user.id,
        target=resolved_target[:512],
        source=resolved_source[:32],
        security_level=level,
        scan_mode=mode,
        scan_scope=scope,
        ref=clean_ref_arg,
        fail_severity=fail,
        notify_email=project.notify_email_default if notify_email is None else bool(notify_email),
        notify_in_app=project.notify_in_app_default if notify_in_app is None else bool(notify_in_app),
        eta_seconds=eta,
        engines=chosen,
        path_excludes=excludes,
        status="queued",
        progress=init_progress,
        commit_sha=sha,
        commit_short=short,
        commit_message=(commit_message or "").strip()[:512] or None,
        commit_author=(commit_author or "").strip()[:256] or None,
        commit=True,
    )
    try:
        notif_svc.notify_scan_started(db, scan, project, user)
    except Exception as exc:
        logger.debug("Scan started notification skipped: %s", exc)
    if APP_ENV == "test":
        run_scan_job(scan.id)
        scan = get_scan(db, scan.id) or scan
    else:
        enqueue_scan(scan.id)
    return scan


def create_multi_branch_scans(
    db: Session,
    user: Any,
    project_id: str,
    *,
    refs: list[str],
    target: str | None = None,
    security_level: str | None = None,
    scan_mode: str | None = None,
    scan_scope: str | None = None,
    notify_email: bool | None = None,
    notify_in_app: bool | None = None,
    engines: list[str] | None = None,
    path_excludes: list[str] | None = None,
    fail_severity: str | None = None,
) -> list[ScanView]:
    clean_refs = _normalize_branches(refs)
    if not clean_refs:
        raise HTTPException(status_code=400, detail="Select at least one branch to scan.")
    clean_refs = clean_refs[:8]
    scans: list[ScanView] = []
    for ref in clean_refs:
        s = create_scan(
            db,
            user,
            project_id,
            target=target,
            security_level=security_level,
            scan_mode=scan_mode,
            scan_scope=scan_scope,
            notify_email=notify_email,
            notify_in_app=notify_in_app,
            ref=ref,
            engines=engines,
            path_excludes=path_excludes,
            fail_severity=fail_severity,
            enforce_quota=True,
        )
        scans.append(s)
    return scans


def handle_github_push_event(db: Session, *, payload: dict, project: ProjectView | None = None) -> dict:
    """Create a scan for push to any of the project's watched branches."""
    from app.services.store_projects import find_projects_for_webhook_repo

    repo = payload.get("repository") or {}
    repo_id = repo.get("id")
    if repo_id is None:
        return {"ok": True, "skipped": "no_repo"}

    ref = str(payload.get("ref") or "")
    if not ref.startswith("refs/heads/"):
        return {"ok": True, "skipped": "not_branch"}
    branch = ref.removeprefix("refs/heads/")

    if project is None:
        candidates = find_projects_for_webhook_repo(db, int(repo_id))
        project = candidates[0] if candidates else None
    if not project:
        return {"ok": True, "skipped": "no_project"}

    watched = set(project_monitored_branches(project))
    primary_watch = (
        getattr(project, "auto_scan_branch", None)
        or project.github_default_branch
        or repo.get("default_branch")
        or "main"
    ).strip()
    if primary_watch:
        watched.add(primary_watch)
    if branch not in watched:
        return {"ok": True, "skipped": "not_watched_branch", "branch": branch, "watched": sorted(watched)}

    head = payload.get("after") or ((payload.get("head_commit") or {}).get("id"))
    if not head or head == "0000000000000000000000000000000000000000":
        return {"ok": True, "skipped": "no_commit"}

    existing_id = db.execute(
        text(
            "SELECT id FROM v_scans_current "
            "WHERE project_id = :pid AND commit_sha = :sha "
            "AND status NOT IN ('failed', 'cancelled', 'deleted') LIMIT 1"
        ),
        {"pid": project.id, "sha": head},
    ).scalar()
    if existing_id:
        return {"ok": True, "skipped": "duplicate", "scan_id": existing_id}

    owner = get_user_by_id(db, project.owner_user_id)
    if not owner:
        return {"ok": False, "error": "owner_missing"}

    head_commit = payload.get("head_commit") or {}
    try:
        scan = create_scan(
            db,
            owner,
            project.id,
            source="github_push",
            ref=branch,
            commit_sha=head,
            commit_message=head_commit.get("message"),
            commit_author=(head_commit.get("author") or {}).get("name")
            or (head_commit.get("author") or {}).get("username"),
            enforce_quota=True,
        )
    except HTTPException as exc:
        if exc.status_code == 429:
            return {"ok": True, "skipped": "quota", "detail": exc.detail}
        raise

    return {"ok": True, "scan_id": scan.id, "status": scan.status}


def cancel_scan(db: Session, user: Any, scan_id: str) -> ScanView:
    scan, project = get_owned_scan(db, user, scan_id, require_write=True)
    actor_role = get_project_role(db, user, project) or "developer"
    if actor_role == "developer" and not bool(getattr(project, "allow_developer_scans", False)):
        raise HTTPException(
            status_code=403,
            detail="Only project owners and security leads can cancel scans unless developer scans are enabled.",
        )
    if scan.status not in {"queued", "running"}:
        raise HTTPException(status_code=400, detail="Only queued or running scans can be cancelled.")

    if scan.status == "queued":
        updated = append_scan_state(
            db,
            scan.id,
            status="cancelled",
            cancel_requested=True,
            error_message="Scan cancelled by user.",
            finished_at=utcnow(),
            eta_seconds=0,
            actor_user_id=user.id,
            reason="scan_cancelled",
            commit=False,
        )
        upsert_scan_progress(
            db,
            scan.id,
            {"phase": "cancelled", "label": "Cancelled", "percent": 100, "eta_remaining_seconds": 0},
            commit=True,
        )
    else:
        updated = append_scan_state(
            db,
            scan.id,
            cancel_requested=True,
            actor_user_id=user.id,
            reason="cancel_requested",
            commit=True,
        )
    return updated or scan


def update_finding_status(
    db: Session,
    user: Any,
    finding_id: str,
    *,
    status: str,
    suppress: bool = False,
    reason: str | None = None,
    suppression_type: str = "false_positive",
    justification: str | None = None,
    expires_in_days: int | None = None,
    request_approval: bool = False,
) -> FindingView:
    status = (status or "").strip().lower()
    if status not in VALID_FINDING_STATUS:
        raise HTTPException(status_code=400, detail="Invalid finding status.")
    finding = get_finding(db, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    _scan, project = get_owned_scan(db, user, finding.scan_id, require_write=True)
    role = get_project_role(db, user, project) or "developer"

    fp = finding.fingerprint or finding_fingerprint(
        engine=finding.engine,
        rule_id=finding.rule_id,
        file_path=finding.file_path,
        line_start=finding.line_start,
        title=finding.title,
    )

    wants_suppression = suppress or status == "false_positive"
    needs_two_person_review = wants_suppression and (
        role == "developer"
        or request_approval
        or (bool(getattr(project, "require_suppression_approval", False)) and role not in {"owner", "security_lead"})
    )

    expires_at = None
    if expires_in_days is not None and int(expires_in_days) > 0:
        expires_at = utcnow() + timedelta(days=int(expires_in_days))

    next_finding_status = status
    if wants_suppression and fp:
        effective_reason = (justification or reason or "")[:512] or None
        effective_just = justification or reason or None
        now = utcnow()
        if needs_two_person_review:
            upsert_suppression(
                db,
                project_id=project.id,
                fingerprint=fp,
                reason=effective_reason,
                created_by_user_id=user.id,
                status="pending_approval",
                suppression_type=suppression_type or "risk_accepted",
                justification=effective_just,
                requested_by_user_id=user.id,
                expires_at=expires_at,
                actor_user_id=user.id,
                commit=False,
            )
            if finding.status == "false_positive":
                next_finding_status = "open"
            else:
                next_finding_status = finding.status
        else:
            upsert_suppression(
                db,
                project_id=project.id,
                fingerprint=fp,
                reason=effective_reason,
                created_by_user_id=user.id,
                status="approved",
                suppression_type=suppression_type or "false_positive",
                justification=effective_just,
                requested_by_user_id=user.id,
                reviewed_by_user_id=user.id,
                reviewed_at=now,
                expires_at=expires_at,
                actor_user_id=user.id,
                commit=False,
            )
            next_finding_status = status

    updated = append_finding_workflow(
        db,
        finding.id,
        status=next_finding_status,
        actor_user_id=user.id,
        reason=(justification or reason or "finding_status_updated"),
        commit=True,
    )
    return updated or finding


def suppress_finding(db: Session, user: Any, finding_id: str, *, reason: str | None = None) -> FindingView:
    return update_finding_status(
        db,
        user,
        finding_id,
        status="false_positive",
        suppress=True,
        reason=reason,
        justification=reason,
    )


def compare_scans(db: Session, user: Any, project_id: str, *, scan_a: str, scan_b: str) -> dict:
    project = get_owned_project(db, user, project_id)
    a, pa = get_owned_scan(db, user, scan_a)
    b, pb = get_owned_scan(db, user, scan_b)
    if pa.id != project.id or pb.id != project.id:
        raise HTTPException(status_code=400, detail="Both scans must belong to this project.")
    comparable = {"completed", "failed"}
    if a.status not in comparable or b.status not in comparable:
        raise HTTPException(
            status_code=400,
            detail="Compare requires two finished scans (completed or policy-failed).",
        )

    def _map(scan: ScanView) -> dict[str, FindingView]:
        out: dict[str, FindingView] = {}
        for f in list_scan_findings(db, scan.id):
            fp = f.fingerprint or finding_fingerprint(
                engine=f.engine,
                rule_id=f.rule_id,
                file_path=f.file_path,
                line_start=f.line_start,
                title=f.title,
            )
            out[fp] = f
        return out

    ma, mb = _map(a), _map(b)
    keys_a, keys_b = set(ma), set(mb)
    added = [public_finding(mb[k]) for k in sorted(keys_b - keys_a)]
    removed = [public_finding(ma[k]) for k in sorted(keys_a - keys_b)]
    unchanged = []
    for k in sorted(keys_a & keys_b):
        unchanged.append({"fingerprint": k, "a": public_finding(ma[k]), "b": public_finding(mb[k])})
    return {
        "project_id": project.id,
        "scan_a": public_scan(a, project.name),
        "scan_b": public_scan(b, project.name),
        "added": added,
        "removed": removed,
        "unchanged_count": len(unchanged),
        "unchanged": unchanged[:200],
        "counts": {"added": len(added), "removed": len(removed), "unchanged": len(unchanged)},
    }


def list_project_git_refs(db: Session, user: Any, project_id: str) -> dict:
    project = get_owned_project(db, user, project_id)
    if not project.github_repo_full_name:
        raise HTTPException(status_code=400, detail="Project has no linked GitHub repository.")
    repo_owner = github_svc.resolve_repo_owner_user(db, user, project)
    return github_svc.list_repo_refs(db, repo_owner, project.github_repo_full_name)


def list_project_branches(db: Session, user: Any, project_id: str) -> dict:
    """Return project branches merged from GitHub refs, monitored branches, and scan history."""
    project = get_owned_project(db, user, project_id)
    default_branch = project.github_default_branch or project.auto_scan_branch or "main"
    monitored = set(project_monitored_branches(project))

    remote_branches: list[str] = []
    if project.github_repo_full_name:
        try:
            repo_owner = github_svc.resolve_repo_owner_user(db, user, project)
            refs = github_svc.list_repo_refs(db, repo_owner, project.github_repo_full_name)
            remote_branches = [str(item.get("name") or "").strip() for item in refs.get("branches") or []]
        except Exception as exc:
            logger.debug("Remote branch lookup skipped for project %s: %s", project.id, str(exc)[:160])

    scans = [s for s in list_scans_v2(db, project_id=project.id, limit=200) if s.status != "deleted"]
    latest_by_branch: dict[str, ScanView] = {}
    scanned_branches: list[str] = []
    for s in scans:
        b = (s.ref or default_branch).strip()
        if b not in latest_by_branch:
            latest_by_branch[b] = s
            scanned_branches.append(b)

    ordered_names = _normalize_branches([default_branch, *monitored, *scanned_branches, *remote_branches])
    items: list[dict] = []
    for name in ordered_names:
        latest = latest_by_branch.get(name)
        findings_count: int | None = None
        if latest:
            summary_raw = latest.summary if isinstance(latest.summary, dict) else None
            if isinstance(summary_raw, dict) and summary_raw.get("findings_count") is not None:
                findings_count = int(summary_raw["findings_count"])
            elif latest.correlated_findings_count is not None:
                findings_count = int(latest.correlated_findings_count)
        items.append(
            {
                "name": name,
                "is_default": name == default_branch,
                "watched": name in monitored,
                "latest_scan_id": latest.id if latest else None,
                "latest_status": latest.status if latest else None,
                "latest_commit_short": latest.commit_short if latest else None,
                "findings_count": findings_count,
                "last_scanned_at": to_iso_utc(latest.finished_at or latest.created_at) if latest else None,
            }
        )
    return {
        "project_id": project.id,
        "default_branch": default_branch,
        "monitored_branches": sorted(monitored),
        "branches": items,
        "total_scans": len(scans),
    }


def workspace_dashboard(db: Session, user: Any) -> dict:
    projects_with_roles = list_projects_with_roles(db, user)
    proj_ids = [p.id for p, _r, _st in projects_with_roles]
    week_ago = utcnow() - timedelta(days=7)

    scans_week = 0
    findings_open = 0
    if proj_ids:
        v_scans = table("v_scans_current", column("id"), column("project_id"), column("created_at"), column("status"))
        v_find = table("v_findings_current", column("scan_id"), column("status"))
        scans_week = int(
            db.scalar(
                select(func.count())
                .select_from(v_scans)
                .where(
                    v_scans.c.project_id.in_(proj_ids),
                    v_scans.c.created_at >= week_ago,
                    v_scans.c.status != "deleted",
                )
            )
            or 0
        )
        latest_scan_ids = _latest_finished_scan_ids(db, proj_ids)
        if latest_scan_ids:
            findings_open = int(
                db.scalar(
                    select(func.count())
                    .select_from(v_find)
                    .where(v_find.c.scan_id.in_(latest_scan_ids), v_find.c.status == "open")
                )
                or 0
            )

    recent = list_scans(db, user, limit=15)
    github = github_svc.connection_status(db, user)
    return {
        "totals": {
            "projects": len(projects_with_roles),
            "scans_this_week": scans_week,
            "open_findings": findings_open,
        },
        "github": github,
        "recent_scans": [public_scan(scan, name) for scan, name in recent],
        "projects": [public_project(p, my_role=r, my_invite_status=st, db=db) for p, r, st in projects_with_roles[:6]],
        "charts": _dashboard_charts(db, user),
    }


def _mask_email_hint(email: str) -> str:
    local, _, domain = (email or "").partition("@")
    if not domain:
        return "***"
    prefix = local[:2] if len(local) > 2 else local[:1]
    return f"{prefix}***@{domain}"


def search_workspace_users(
    db: Session,
    actor: Any,
    *,
    query: str,
    project_id: str | None = None,
    limit: int = 8,
) -> list[dict]:
    clean_q = (query or "").strip().lstrip("@")
    if len(clean_q) < 2:
        return []
    limit = min(max(limit, 1), 20)
    candidates = [
        u
        for u in list_users_v2(db, status="active", query=clean_q)
        if u.role != "admin" and u.id != actor.id
    ]
    candidates.sort(key=lambda u: (u.display_name or "").lower())

    member_map: dict[str, MemberView] = {}
    owner_id: str | None = None
    if project_id:
        proj = get_owned_project(db, actor, project_id)
        owner_id = proj.owner_user_id
        for m in list_project_members_v2(db, proj.id):
            member_map[m.user_id] = m

    out: list[dict] = []
    q_low = clean_q.lower()
    for u in candidates:
        if owner_id and u.id == owner_id:
            continue
        existing = member_map.get(u.id)
        exact_email = (u.email or "").lower() == q_low
        out.append(
            {
                "id": u.id,
                "display_name": u.display_name,
                "username": getattr(u, "username", None),
                "avatar": getattr(u, "avatar", "slate") or "slate",
                "email_hint": u.email if exact_email else _mask_email_hint(u.email),
                "existing_role": existing.role if existing else None,
                "existing_invite_status": existing.invite_status if existing else None,
            }
        )
        if len(out) >= limit:
            break
    return out


def _serialize_project_member(project_id: str, member: MemberView, user_row: Any) -> dict:
    return {
        "id": member.id,
        "project_id": project_id,
        "user_id": user_row.id,
        "email": user_row.email,
        "username": getattr(user_row, "username", None),
        "display_name": getattr(user_row, "display_name", None),
        "avatar": getattr(user_row, "avatar", "slate") or "slate",
        "role": member.role,
        "invite_status": getattr(member, "invite_status", "accepted") or "accepted",
        "added_by_user_id": member.added_by_user_id,
        "invited_at": to_iso_utc(getattr(member, "invited_at", None) or member.created_at),
        "responded_at": to_iso_utc(getattr(member, "responded_at", None))
        if getattr(member, "responded_at", None)
        else None,
        "created_at": member.created_at,
    }


def list_project_members(db: Session, user: Any, project_id: str) -> list[dict]:
    project = get_owned_project(db, user, project_id)
    owner_user = get_user_by_id(db, project.owner_user_id)
    items: list[dict] = []
    if owner_user:
        items.append(
            {
                "id": f"owner-{owner_user.id}",
                "project_id": project.id,
                "user_id": owner_user.id,
                "email": owner_user.email,
                "username": getattr(owner_user, "username", None),
                "display_name": getattr(owner_user, "display_name", None),
                "avatar": getattr(owner_user, "avatar", "slate") or "slate",
                "role": "owner",
                "invite_status": "accepted",
                "added_by_user_id": owner_user.id,
                "invited_at": to_iso_utc(project.created_at),
                "responded_at": to_iso_utc(project.created_at),
                "created_at": project.created_at,
            }
        )

    for m in list_project_members_v2(db, project.id):
        u = get_user_by_id(db, m.user_id)
        if not u or u.id == project.owner_user_id:
            continue
        items.append(_serialize_project_member(project.id, m, u))
    return items


def add_or_update_project_member(
    db: Session,
    actor: Any,
    project_id: str,
    *,
    email: str | None = None,
    username: str | None = None,
    user_id: str | None = None,
    role: str,
    require_acceptance: bool = False,
) -> dict:
    project, actor_role = get_project_with_role(
        db,
        actor,
        project_id,
        allowed_roles={"owner", "security_lead"},
        require_write=True,
    )
    norm_role = (role or "").strip().lower()
    if norm_role not in VALID_MEMBER_ROLES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid role. Allowed roles: {', '.join(sorted(VALID_MEMBER_ROLES))}",
        )
    if norm_role == "security_lead" and actor_role != "owner":
        raise HTTPException(
            status_code=403,
            detail="Only the project owner can assign the Security Lead role.",
        )

    target_user = None
    if user_id:
        target_user = get_user_by_id(db, user_id.strip())
    elif email and "@" in email.strip() and not email.strip().startswith("@"):
        target_user = get_user_by_email(db, email.strip().lower())
    elif username or (email and email.strip().startswith("@")):
        handle = (username or email or "").strip().lstrip("@").lower()
        if handle:
            target_user = get_user_by_username(db, handle)

    if not target_user:
        raise HTTPException(status_code=404, detail="Target user not found. Pick an active verified user.")
    if target_user.status != "active":
        raise HTTPException(status_code=400, detail="Target user account is not active.")
    if target_user.id == project.owner_user_id:
        raise HTTPException(status_code=400, detail="User is already the project owner.")

    now = utcnow()
    existing = get_project_member(db, project.id, target_user.id)
    prev_status = existing.invite_status if existing is not None else None
    is_new_or_reinvite = existing is None or prev_status == "declined"
    next_status = (
        "pending"
        if (require_acceptance and is_new_or_reinvite)
        else (existing.invite_status if existing and require_acceptance else "accepted")
    )
    should_send_invite_email = is_new_or_reinvite or prev_status == "pending" or next_status == "pending"

    member_view = upsert_project_membership(
        db,
        project_id=project.id,
        user_id=target_user.id,
        role=norm_role,
        invite_status=next_status,
        actor_user_id=actor.id,
        invited_at=now if (existing is None or next_status == "pending") else existing.invited_at,
        responded_at=None if next_status == "pending" else (existing.responded_at if existing else now),
        reason="project_member_invited" if next_status == "pending" else "project_member_added",
        commit=False,
    )
    assert member_view is not None

    actor_handle = f"@{actor.username}" if getattr(actor, "username", None) else actor.display_name
    role_label = norm_role.replace("_", " ").title()
    if should_send_invite_email:
        rate_limiter.check(f"team_invite:{actor.id}:{target_user.id}", 3, 600)
        rate_limiter.check(f"team_invite_proj:{project.id}", 20, 600)
        email_svc.send_project_invite(
            db,
            target_user,
            inviter_name=actor_handle,
            project_name=project.name,
            project_id=project.id,
            role_label=role_label,
            requires_acceptance=(next_status == "pending"),
        )

    record_audit_event(
        db,
        action="project.member.invited" if next_status == "pending" else "project.member.added",
        actor_user_id=actor.id,
        target_user_id=target_user.id,
        metadata={
            "project_id": project.id,
            "role": norm_role,
            "invite_status": next_status,
            "member_email": target_user.email,
            "email_sent": should_send_invite_email,
        },
    )
    db.commit()

    notif_svc.create_notification(
        db,
        user_id=target_user.id,
        category="team_invite",
        priority="high" if next_status == "pending" else "normal",
        sender=actor,
        project_id=project.id,
        title=f"Team invitation · {project.name}" if next_status == "pending" else f"Added to {project.name}",
        body=(
            f"{actor_handle} invited you to collaborate on {project.name} as {role_label}."
            if next_status == "pending"
            else f"{actor_handle} assigned you to {project.name} as {role_label}."
        ),
        action_url=f"/user/invites/{project.id}" if next_status == "pending" else f"/user/projects/{project.id}",
        action_label="Review invite" if next_status == "pending" else "Open project",
        metadata={
            "project_id": project.id,
            "project_name": project.name,
            "project_member_id": member_view.id,
            "role": norm_role,
            "invite_status": next_status,
        },
    )
    workspace_broadcaster.broadcast_project_members_updated(
        db, project.id, extra_user_ids={target_user.id, actor.id}
    )

    return _serialize_project_member(project.id, member_view, target_user)


def update_project_member_role(
    db: Session,
    actor: Any,
    project_id: str,
    member_user_id: str,
    *,
    role: str,
    resend_invite: bool = False,
) -> dict:
    project, actor_role = get_project_with_role(
        db,
        actor,
        project_id,
        allowed_roles={"owner", "security_lead"},
        require_write=True,
    )
    norm_role = (role or "").strip().lower()
    if norm_role not in VALID_MEMBER_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role.")
    member = get_project_member(db, project.id, member_user_id)
    if not member:
        raise HTTPException(status_code=404, detail="Project member not found.")
    if (norm_role == "security_lead" or member.role == "security_lead") and actor_role != "owner":
        raise HTTPException(status_code=403, detail="Only the project owner can change Security Lead roles.")
    if member.user_id == actor.id:
        raise HTTPException(status_code=403, detail="You cannot modify your own project role.")

    target_user = get_user_by_id(db, member_user_id)
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found.")

    reinvite = resend_invite and member.invite_status in {"declined", "pending"}
    next_status = "pending" if reinvite else member.invite_status
    next_invited_at = utcnow() if reinvite else member.invited_at
    next_responded_at = None if reinvite else member.responded_at

    updated_member = upsert_project_membership(
        db,
        project_id=project.id,
        user_id=member_user_id,
        role=norm_role,
        invite_status=next_status,
        actor_user_id=actor.id,
        invited_at=next_invited_at,
        responded_at=next_responded_at,
        reason="project_member_updated",
        commit=False,
    )
    assert updated_member is not None

    actor_handle = f"@{actor.username}" if getattr(actor, "username", None) else actor.display_name
    role_label = norm_role.replace("_", " ").title()
    if resend_invite and updated_member.invite_status == "pending":
        rate_limiter.check(f"team_invite:{actor.id}:{target_user.id}", 3, 600)
        rate_limiter.check(f"team_invite_proj:{project.id}", 20, 600)
        email_svc.send_project_invite(
            db,
            target_user,
            inviter_name=actor_handle,
            project_name=project.name,
            project_id=project.id,
            role_label=role_label,
            requires_acceptance=True,
        )

    record_audit_event(
        db,
        action="project.member.updated",
        actor_user_id=actor.id,
        target_user_id=member_user_id,
        metadata={
            "project_id": project.id,
            "role": norm_role,
            "invite_status": updated_member.invite_status,
            "resend_invite": resend_invite,
        },
    )
    db.commit()

    notif_svc.create_notification(
        db,
        user_id=target_user.id,
        category="team_invite" if resend_invite else "update",
        priority="normal",
        sender=actor,
        project_id=project.id,
        title=f"Team role updated · {project.name}" if not resend_invite else f"Team invitation · {project.name}",
        body=f"{actor_handle} set your role on {project.name} to {role_label}.",
        action_url=(
            f"/user/projects/{project.id}"
            if updated_member.invite_status == "accepted"
            else f"/user/invites/{project.id}"
        ),
        action_label="Open project" if updated_member.invite_status == "accepted" else "Review invite",
        metadata={
            "project_id": project.id,
            "project_name": project.name,
            "project_member_id": updated_member.id,
            "role": norm_role,
            "invite_status": updated_member.invite_status,
        },
    )
    workspace_broadcaster.broadcast_project_members_updated(
        db, project.id, extra_user_ids={target_user.id, actor.id}
    )
    return _serialize_project_member(project.id, updated_member, target_user)


def respond_to_project_invite(
    db: Session,
    user: Any,
    project_id: str,
    *,
    decision: str,
) -> dict:
    from app.services.store_projects import list_user_notifications_rows, transition_notification_state

    norm = (decision or "").strip().lower()
    if norm not in {"accepted", "declined"}:
        raise HTTPException(status_code=400, detail="Decision must be 'accepted' or 'declined'.")
    project = get_project(db, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project invitation not found.")
    member = get_project_member(db, project.id, user.id)
    if not member:
        raise HTTPException(status_code=404, detail="Project invitation not found.")

    now = utcnow()
    updated_member = upsert_project_membership(
        db,
        project_id=project.id,
        user_id=user.id,
        role=member.role,
        invite_status=norm,
        actor_user_id=user.id,
        invited_at=member.invited_at,
        responded_at=now,
        reason=f"project_invite_{norm}",
        commit=False,
    )
    assert updated_member is not None

    invite_views, _, _ = list_user_notifications_rows(db, user.id, category="team_invite", limit=200)
    for nv in invite_views:
        if nv.project_id == project.id and nv.read_at is None:
            transition_notification_state(db, nv.id, user.id, next_state="read", commit=False)

    record_audit_event(
        db,
        action=f"project.invite.{norm}",
        actor_user_id=user.id,
        target_user_id=member.added_by_user_id or project.owner_user_id,
        metadata={"project_id": project.id, "role": member.role, "invite_status": norm},
    )
    db.commit()

    user_handle = f"@{user.username}" if getattr(user, "username", None) else user.display_name
    inviter_id = member.added_by_user_id or project.owner_user_id
    role_label = (updated_member.role or "developer").replace("_", " ").title()
    notif_svc.create_notification(
        db,
        user_id=inviter_id,
        category="update",
        priority="normal",
        sender=user,
        project_id=project.id,
        title=f"Invite {norm} · {project.name}",
        body=f"{user_handle} {norm} your invitation to join {project.name} as {role_label}.",
        action_url=f"/user/projects/{project.id}",
        action_label="View team",
        metadata={
            "event": f"team_invite_{norm}",
            "project_id": project.id,
            "project_name": project.name,
            "member_user_id": user.id,
            "role": updated_member.role,
            "invite_status": norm,
        },
    )
    if project.owner_user_id != inviter_id:
        notif_svc.create_notification(
            db,
            user_id=project.owner_user_id,
            category="update",
            priority="normal",
            sender=user,
            project_id=project.id,
            title=f"Team update · {project.name}",
            body=f"{user_handle} {norm} membership as {role_label}.",
            action_url=f"/user/projects/{project.id}",
            action_label="View team",
            metadata={"project_id": project.id, "invite_status": norm, "member_user_id": user.id},
        )

    workspace_broadcaster.broadcast_project_members_updated(
        db, project.id, extra_user_ids={user.id, inviter_id, project.owner_user_id}
    )
    return _serialize_project_member(project.id, updated_member, user)


def list_pending_invites_for_user(db: Session, user: Any) -> list[dict]:
    pending = list_user_pending_memberships(db, user.id)
    if not pending:
        return []
    proj_map = {p.id: p for p in list_projects_v2(db, ids=[m.project_id for m in pending])}
    inviter_ids = {
        m.added_by_user_id or (proj_map[m.project_id].owner_user_id if m.project_id in proj_map else None)
        for m in pending
    }
    inviters = {uid: get_user_by_id(db, uid) for uid in inviter_ids if uid}
    out: list[dict] = []
    for m in pending:
        p = proj_map.get(m.project_id)
        if not p:
            continue
        inviter = inviters.get(m.added_by_user_id or p.owner_user_id)
        out.append(
            {
                "id": m.id,
                "project_id": p.id,
                "project_name": p.name,
                "github_repo_full_name": p.github_repo_full_name,
                "role": m.role,
                "invite_status": m.invite_status,
                "invited_at": to_iso_utc(m.invited_at or m.created_at),
                "inviter": {
                    "id": inviter.id,
                    "display_name": inviter.display_name,
                    "username": getattr(inviter, "username", None),
                    "avatar": getattr(inviter, "avatar", "slate") or "slate",
                }
                if inviter
                else None,
            }
        )
    return out


def get_project_invite_detail(db: Session, user: Any, project_id: str) -> dict:
    project = get_project(db, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project invitation not found.")
    member = get_project_member(db, project.id, user.id)
    if not member:
        raise HTTPException(status_code=404, detail="Project invitation not found.")
    inviter = get_user_by_id(db, member.added_by_user_id or project.owner_user_id)
    return {
        "id": member.id,
        "project_id": project.id,
        "project_name": project.name,
        "project_description": project.description or "",
        "github_repo_full_name": project.github_repo_full_name,
        "role": member.role,
        "invite_status": member.invite_status,
        "invited_at": to_iso_utc(member.invited_at or member.created_at),
        "responded_at": to_iso_utc(member.responded_at) if member.responded_at else None,
        "inviter": {
            "id": inviter.id,
            "display_name": inviter.display_name,
            "username": getattr(inviter, "username", None),
            "avatar": getattr(inviter, "avatar", "slate") or "slate",
        }
        if inviter
        else None,
    }


def remove_project_member(
    db: Session,
    actor: Any,
    project_id: str,
    member_user_id: str,
) -> None:
    project = get_owned_project(db, actor, project_id, allowed_roles={"owner"}, require_write=True)
    member = get_project_member(db, project.id, member_user_id)
    if not member:
        raise HTTPException(status_code=404, detail="Project member not found.")

    upsert_project_membership(
        db,
        project_id=project.id,
        user_id=member_user_id,
        role=member.role,
        invite_status=member.invite_status,
        actor_user_id=actor.id,
        is_removed=True,
        reason="project_member_removed",
        commit=False,
    )
    record_audit_event(
        db,
        action="project.member.removed",
        actor_user_id=actor.id,
        target_user_id=member_user_id,
        metadata={"project_id": project.id},
    )
    db.commit()
    workspace_broadcaster.broadcast_project_members_updated(
        db, project.id, extra_user_ids={member_user_id, actor.id}
    )


def public_suppression(row: SuppressionView | Any) -> dict:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "fingerprint": row.fingerprint,
        "reason": row.reason,
        "status": getattr(row, "status", "approved") or "approved",
        "suppression_type": getattr(row, "suppression_type", "false_positive") or "false_positive",
        "justification": getattr(row, "justification", None) or row.reason,
        "created_by_user_id": row.created_by_user_id,
        "requested_by_user_id": getattr(row, "requested_by_user_id", None) or row.created_by_user_id,
        "reviewed_by_user_id": getattr(row, "reviewed_by_user_id", None),
        "reviewed_at": getattr(row, "reviewed_at", None),
        "expires_at": getattr(row, "expires_at", None),
        "created_at": row.created_at,
    }


def list_project_suppressions(db: Session, user: Any, project_id: str) -> list[dict]:
    project = get_owned_project(db, user, project_id)
    expire_stale_suppressions(db, project.id)
    rows = list_suppressions(db, project.id)
    return [public_suppression(r) for r in rows]


def review_finding_suppression(
    db: Session,
    reviewer: Any,
    project_id: str,
    suppression_id: str,
    *,
    decision: str,
    review_note: str | None = None,
    expires_in_days: int | None = None,
) -> dict:
    project, role = get_project_with_role(db, reviewer, project_id, require_write=True)
    if role not in {"owner", "security_lead"} and reviewer.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Only project owners, security leads, or admins can review suppressions.",
        )

    norm_decision = (decision or "").strip().lower()
    if norm_decision not in {"approved", "rejected"}:
        raise HTTPException(status_code=400, detail="Decision must be 'approved' or 'rejected'.")

    supp = get_suppression(db, project.id, suppression_id=suppression_id)
    if not supp:
        raise HTTPException(status_code=404, detail="Suppression record not found.")

    now = utcnow()
    next_expires = (
        now + timedelta(days=int(expires_in_days))
        if (expires_in_days is not None and int(expires_in_days) > 0)
        else supp.expires_at
    )
    updated_supp = upsert_suppression(
        db,
        project_id=project.id,
        fingerprint=supp.fingerprint,
        reason=review_note[:512] if review_note else supp.reason,
        created_by_user_id=supp.created_by_user_id,
        status=norm_decision,
        suppression_type=supp.suppression_type,
        justification=supp.justification,
        requested_by_user_id=supp.requested_by_user_id,
        reviewed_by_user_id=reviewer.id,
        reviewed_at=now,
        expires_at=next_expires,
        actor_user_id=reviewer.id,
        suppression_id=supp.id,
        commit=False,
    )
    assert updated_supp is not None

    scans = list_scans_v2(db, project_id=project.id, limit=500)
    if supp.fingerprint:
        for s in scans:
            for f in list_scan_findings(db, s.id):
                if f.fingerprint != supp.fingerprint:
                    continue
                if norm_decision == "approved" and f.status != "false_positive":
                    append_finding_workflow(
                        db,
                        f.id,
                        status="false_positive",
                        actor_user_id=reviewer.id,
                        reason="suppression_approved",
                        commit=False,
                    )
                elif norm_decision == "rejected" and f.status == "false_positive":
                    append_finding_workflow(
                        db,
                        f.id,
                        status="open",
                        actor_user_id=reviewer.id,
                        reason="suppression_rejected",
                        commit=False,
                    )

    record_audit_event(
        db,
        action="finding.suppression.reviewed",
        actor_user_id=reviewer.id,
        target_user_id=supp.requested_by_user_id or supp.created_by_user_id,
        metadata={
            "project_id": project.id,
            "suppression_id": updated_supp.id,
            "fingerprint": updated_supp.fingerprint,
            "decision": norm_decision,
        },
    )
    db.commit()
    return public_suppression(updated_supp)
