from __future__ import annotations

import json
import logging
import re
import secrets
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import case, desc, func, or_, select
from sqlalchemy.orm import Session, object_session

from app.core.config import (
    APP_ENV,
    PUBLIC_APP_URL,
    SCAN_CONCURRENT_LIMIT,
    SCAN_RATE_LIMIT,
    SCAN_RATE_WINDOW_SECONDS,
)
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.rate_limit import rate_limiter
from app.core.time import ensure_utc, to_iso_utc, utcnow
from app.models import (
    AppNotification,
    Finding,
    FindingSuppression,
    Project,
    ProjectMember,
    Scan,
    ScanSbomArtifact,
    User,
)
from app.services import email as email_svc
from app.services import github as github_svc
from app.services import notifications as notif_svc
from app.services.audit import record_audit_event
from app.services.compliance import compute_finding_sla
from app.services.engines import ALL_ENGINES, DEFAULT_ENGINES
from app.services.engines.dast_probe import DastTargetBlockedError, validate_dast_target_url
from app.services.engines.normalize import finding_fingerprint, public_repo_path
from app.services.engines.trivy_sbom import analyze_cyclonedx_sbom
from app.services.scan_clone import CloneError, validate_git_ref
from app.services.scan_runner import enqueue_scan, estimate_eta_seconds, run_scan_job
from app.services.ws_hub import workspace_broadcaster

FINDING_STATUSES = {"open", "triage", "fixed", "false_positive"}
VALID_FINDING_STATUS = FINDING_STATUSES
VALID_MEMBER_ROLES = {"security_lead", "developer", "auditor"}
_SEVERITY_KEYS = ("critical", "high", "medium", "low", "info")
logger = logging.getLogger(__name__)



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


def _accessible_project_filter(db: Session, user: User):
    accepted_ids = list(
        db.scalars(
            select(ProjectMember.project_id).where(
                ProjectMember.user_id == user.id,
                ProjectMember.invite_status == "accepted",
            )
        ).all()
    )
    if accepted_ids:
        return (Project.owner_user_id == user.id) | (Project.id.in_(accepted_ids))
    return Project.owner_user_id == user.id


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


def project_monitored_branches(project: Project) -> list[str]:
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
    fallback = getattr(project, "auto_scan_branch", None) or project.github_default_branch
    return _normalize_branches([fallback] if fallback else None)


def _dashboard_charts(db: Session, user: User) -> dict:
    """Compare previous scan runs + open-finding distributions for the user dashboard."""
    owned = _accessible_project_filter(db, user)

    # Look back over recent finished scans; prefer ones that still have finding rows.
    # (Newest commits can be clean redeploys while open findings live on older scans.)
    candidates = db.execute(
        select(Scan, Project.name, func.count(Finding.id))
        .join(Project, Scan.project_id == Project.id)
        .outerjoin(Finding, Finding.scan_id == Scan.id)
        .where(owned, Scan.status.in_(("completed", "failed")))
        .group_by(Scan.id, Project.name)
        .order_by(Scan.created_at.desc())
        .limit(120)
    ).all()
    with_findings = [(scan, name) for scan, name, count in candidates if int(count or 0) > 0][:30]
    if len(with_findings) >= 2:
        run_rows = list(reversed(with_findings))
    else:
        run_rows = list(reversed([(scan, name) for scan, name, _ in candidates[:30]]))
    run_ids = [scan.id for scan, _ in run_rows]

    # Prefer live Finding rows — older summaries often omit by_severity / findings_count.
    sev_by_scan: dict[str, dict[str, int]] = {sid: _empty_severity() for sid in run_ids}
    total_by_scan: dict[str, int] = {sid: 0 for sid in run_ids}
    family_by_scan: dict[str, dict[str, int]] = {sid: {} for sid in run_ids}
    if run_ids:
        for scan_id, severity, count in db.execute(
            select(Finding.scan_id, Finding.severity, func.count())
            .where(Finding.scan_id.in_(run_ids))
            .group_by(Finding.scan_id, Finding.severity)
        ).all():
            sid = str(scan_id)
            key = str(severity or "info").lower()
            n = int(count)
            if sid in sev_by_scan and key in sev_by_scan[sid]:
                sev_by_scan[sid][key] = n
            if sid in total_by_scan:
                total_by_scan[sid] += n
        for scan_id, family, count in db.execute(
            select(Finding.scan_id, Finding.vuln_family, func.count())
            .where(Finding.scan_id.in_(run_ids))
            .group_by(Finding.scan_id, Finding.vuln_family)
        ).all():
            sid = str(scan_id)
            if sid in family_by_scan:
                family_by_scan[sid][str(family or "other")] = int(count)

    runs: list[dict] = []
    for scan, project_name in run_rows:
        summary: dict = {}
        if scan.summary_json:
            try:
                parsed = json.loads(scan.summary_json)
                if isinstance(parsed, dict):
                    summary = parsed
            except json.JSONDecodeError:
                summary = {}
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
                "project_name": project_name,
                "label": label,
                "status": scan.status,
                "created_at": scan.finished_at or scan.created_at,
                "findings_count": findings_count,
                "by_severity": by_sev,
                "by_family": by_family,
            }
        )

    open_by_severity = _empty_severity()
    for severity, count in db.execute(
        select(Finding.severity, func.count())
        .select_from(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Project, Scan.project_id == Project.id)
        .where(owned, Finding.status == "open")
        .group_by(Finding.severity)
    ).all():
        key = str(severity or "info").lower()
        if key in open_by_severity:
            open_by_severity[key] = int(count)

    open_by_severity_by_project: dict[str, dict[str, int]] = {}
    for project_id, severity, count in db.execute(
        select(Scan.project_id, Finding.severity, func.count())
        .select_from(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Project, Scan.project_id == Project.id)
        .where(owned, Finding.status == "open")
        .group_by(Scan.project_id, Finding.severity)
    ).all():
        pid = str(project_id)
        bucket = open_by_severity_by_project.setdefault(pid, _empty_severity())
        key = str(severity or "info").lower()
        if key in bucket:
            bucket[key] = int(count)

    open_by_family: dict[str, int] = {}
    for family, count in db.execute(
        select(Finding.vuln_family, func.count())
        .select_from(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Project, Scan.project_id == Project.id)
        .where(owned, Finding.status == "open")
        .group_by(Finding.vuln_family)
        .order_by(func.count().desc())
        .limit(8)
    ).all():
        open_by_family[str(family or "other")] = int(count)

    open_by_engine: dict[str, int] = {}
    for engine, count in db.execute(
        select(Finding.engine, func.count())
        .select_from(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Project, Scan.project_id == Project.id)
        .where(owned, Finding.status == "open")
        .group_by(Finding.engine)
        .order_by(func.count().desc())
        .limit(8)
    ).all():
        open_by_engine[str(engine or "other")] = int(count)

    outcomes = {"completed": 0, "failed": 0, "cancelled": 0, "running": 0, "queued": 0}
    for status, count in db.execute(
        select(Scan.status, func.count())
        .select_from(Scan)
        .join(Project, Scan.project_id == Project.id)
        .where(owned)
        .group_by(Scan.status)
    ).all():
        key = str(status or "").lower()
        if key in outcomes:
            outcomes[key] = int(count)
        elif key:
            outcomes[key] = int(count)

    return {
        "runs": runs,
        "open_by_severity": open_by_severity,
        "open_by_severity_by_project": open_by_severity_by_project,
        "open_by_family": open_by_family,
        "open_by_engine": open_by_engine,
        "scan_outcomes": outcomes,
    }


def _resolve_project_security_flags(db: Session | None, project: Project, role: str | None) -> dict:
    allow_dev = bool(getattr(project, "allow_developer_scans", False))
    owner_gh_connected = True
    owner_gh_reauth = False
    if db is not None and getattr(project, "github_repo_id", None) is not None:
        owner_row = db.get(User, project.owner_user_id) if project.owner_user_id else None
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
    project: Project,
    *,
    my_role: str | None = None,
    my_invite_status: str | None = None,
    db: Session | None = None,
) -> dict:
    opts = project_scan_options(project)
    monitored = project_monitored_branches(project)
    sess = db or object_session(project)
    flags = _resolve_project_security_flags(sess, project, my_role)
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



def project_scan_options(project: Project) -> dict:
    """Saved Advanced defaults for this project (engines, excludes, gates, mode)."""
    default = {
        "engines": list(ALL_ENGINES),
        "path_excludes": ["node_modules/**", "vendor/**", "dist/**"],
        "fail_severity": "off",
        "scan_mode": "rules_plus_ai",
        "scan_scope": "full",
    }
    raw = getattr(project, "scan_options_json", None)
    if not raw:
        return default
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return default
    except json.JSONDecodeError:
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


def set_project_scan_options(
    project: Project,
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
    project.scan_options_json = json.dumps(current)
    return current



def _progress(scan: Scan) -> dict | None:
    if not scan.progress_json:
        return None
    try:
        return json.loads(scan.progress_json)
    except json.JSONDecodeError:
        return None


def _git_history(scan: Scan) -> list:
    if not scan.git_history_json:
        return []
    try:
        data = json.loads(scan.git_history_json)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def public_scan(scan: Scan, project_name: str | None = None) -> dict:
    summary = None
    if scan.summary_json:
        try:
            summary = json.loads(scan.summary_json)
        except json.JSONDecodeError:
            summary = None
    risk = None
    if scan.risk_summary_json:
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
    elif summary is None and risk is None and scan.status in ("completed", "succeeded", "failed"):
        try:
            from sqlalchemy.orm import object_session
            sess = object_session(scan)
            if sess is not None:
                from app.models.workspace import Finding
                rows = (
                    sess.query(Finding.severity, Finding.risk_score, Finding.effective_priority_score)
                    .filter(Finding.scan_id == scan.id)
                    .all()
                )
                if rows:
                    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
                    max_r = 0.0
                    for sev, rs, eps in rows:
                        s = (sev or "info").lower()
                        if s in sev_counts:
                            sev_counts[s] += 1
                        r = max(float(rs or 0.0), float(eps or 0.0))
                        if r > max_r:
                            max_r = r
                    summary = {
                        "findings_count": len(rows),
                        "by_severity": sev_counts,
                        "max_risk": round(max_r, 1),
                    }
                    risk = {
                        "max_risk": round(max_r, 1),
                        "open_findings": len(rows),
                        "by_severity": sev_counts,
                    }
        except Exception as exc:
            logger.debug("Fallback scan summary load skipped: %s", exc)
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


def _scan_options(scan: Scan) -> dict:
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


def public_finding(finding: Finding) -> dict:
    countermeasures = None
    if finding.countermeasures_json:
        try:
            countermeasures = json.loads(finding.countermeasures_json)
        except json.JSONDecodeError:
            countermeasures = None

    try:
        matched_engines = json.loads(finding.matched_engines_json or "[]")
        if not isinstance(matched_engines, list) or not matched_engines:
            matched_engines = [finding.engine] if getattr(finding, "engine", None) else ["unknown"]
    except Exception:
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
        # Phase 6A fields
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


def get_project_role(db: Session, user: User, project: Project) -> str | None:
    """
    Returns 'owner', 'security_lead', 'developer', 'auditor', or None if the user
    is not an accepted member of project.
    """
    if project.owner_user_id == user.id:
        return "owner"
    member = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == user.id,
            ProjectMember.invite_status == "accepted",
        )
    )
    return member.role if member else None


def get_project_with_role(
    db: Session,
    user: User,
    project_id: str,
    *,
    allowed_roles: set[str] | None = None,
    require_write: bool = False,
) -> tuple[Project, str]:
    project = db.scalar(select(Project).where(Project.id == project_id))
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    role = get_project_role(db, user, project)
    if role is None:
        # Preserve strict 404 isolation for non-members
        raise HTTPException(status_code=404, detail="Project not found.")

    if require_write and role == "auditor":
        raise HTTPException(status_code=403, detail="Auditor role has read-only access.")

    if allowed_roles is not None and role not in allowed_roles:
        raise HTTPException(status_code=403, detail=f"Role '{role}' is not authorized for this action.")

    return project, role


def get_owned_project(
    db: Session,
    user: User,
    project_id: str,
    *,
    require_write: bool = False,
    allowed_roles: set[str] | None = None,
) -> Project:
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
    user: User,
    scan_id: str,
    *,
    require_write: bool = False,
    allowed_roles: set[str] | None = None,
) -> tuple[Scan, Project]:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id))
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
    """
    Transitions any FindingSuppression with expires_at < utcnow() to status='expired'
    and re-opens any findings in the project's scans that were suppressed solely by that fingerprint.
    """
    now = utcnow()
    rows = list(
        db.scalars(
            select(FindingSuppression).where(
                FindingSuppression.project_id == project_id,
                FindingSuppression.status == "approved",
                FindingSuppression.expires_at.isnot(None),
            )
        ).all()
    )
    expired_fps: set[str] = set()
    for row in rows:
        exp = ensure_utc(row.expires_at)
        if exp and exp < now:
            row.status = "expired"
            db.add(row)
            if row.fingerprint:
                expired_fps.add(row.fingerprint)

    if expired_fps:
        scan_ids = list(
            db.scalars(select(Scan.id).where(Scan.project_id == project_id)).all()
        )
        if scan_ids:
            findings_to_reopen = list(
                db.scalars(
                    select(Finding).where(
                        Finding.scan_id.in_(scan_ids),
                        Finding.fingerprint.in_(sorted(expired_fps)),
                        Finding.status == "false_positive",
                    )
                ).all()
            )
            for f in findings_to_reopen:
                f.status = "open"
                db.add(f)
        db.commit()

    return len(expired_fps)


def list_projects(db: Session, user: User) -> list[Project]:
    stmt = (
        select(Project)
        .where(_accessible_project_filter(db, user))
        .order_by(Project.created_at.desc())
    )
    return list(db.scalars(stmt))


def list_projects_with_roles(db: Session, user: User) -> list[tuple[Project, str, str]]:
    """Return `(project, role, invite_status)` for owned + accepted shared projects."""
    projects = list_projects(db, user)
    if not projects:
        return []
    members = {
        m.project_id: m
        for m in db.scalars(
            select(ProjectMember).where(
                ProjectMember.user_id == user.id,
                ProjectMember.invite_status == "accepted",
            )
        ).all()
    }
    out: list[tuple[Project, str, str]] = []
    for p in projects:
        if p.owner_user_id == user.id:
            out.append((p, "owner", "accepted"))
        else:
            m = members.get(p.id)
            out.append((p, m.role if m else "developer", getattr(m, "invite_status", "accepted") if m else "accepted"))
    return out



def _webhook_callback_url() -> str:
    return f"{PUBLIC_APP_URL.rstrip('/')}/webhooks/github"


def _clear_webhook_fields(project: Project) -> None:
    project.github_webhook_id = None
    project.github_webhook_secret = None


def sync_project_webhook(db: Session, user: User, project: Project) -> None:
    """Ensure GitHub webhook exists iff auto_scan_on_push and a repo are set."""
    want = bool(project.auto_scan_on_push) and bool(project.github_repo_full_name)
    full_name = project.github_repo_full_name or ""
    hook_id = getattr(project, "github_webhook_id", None)

    if not want:
        if hook_id and full_name:
            try:
                github_svc.delete_repo_webhook(db, user, full_name=full_name, hook_id=int(hook_id))
            except Exception as exc:  # noqa: BLE001 — best-effort cleanup
                logger.warning("webhook delete failed: %s", str(exc)[:200])
        _clear_webhook_fields(project)
        return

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
    except Exception as exc:  # noqa: BLE001
        logger.warning("webhook create failed: %s", str(exc)[:200])
        raise HTTPException(status_code=400, detail="Could not register GitHub push webhook.") from exc

    # Remove previous hook if recreate
    if hook_id and int(hook_id) != int(new_id) and full_name:
        try:
            github_svc.delete_repo_webhook(db, user, full_name=full_name, hook_id=int(hook_id))
        except Exception as exc:  # noqa: BLE001
            logger.debug("Previous GitHub webhook cleanup skipped: %s", exc)

    project.github_webhook_id = int(new_id)
    project.github_webhook_secret = encrypt_secret(secret)


def create_project(
    db: Session,
    user: User,
    *,
    name: str,
    description: str = "",
    github_repo_id: int | None = None,
    security_level: str = "strict",
    auto_scan_on_push: bool = False,
    auto_scan_branch: str | None = None,
    monitored_branches: list[str] | None = None,
    allow_developer_scans: bool = False,
) -> Project:
    level = security_level if security_level in {"basic", "standard", "strict"} else "strict"
    project = Project(
        owner_user_id=user.id,
        name=name.strip(),
        description=(description or "").strip(),
        security_level=level,
        auto_scan_on_push=bool(auto_scan_on_push),
        allow_developer_scans=bool(allow_developer_scans),
    )
    if github_repo_id is not None:
        repo = github_svc.verify_owned_repo(db, user, github_repo_id)
        project.github_repo_id = int(repo["id"])
        project.github_repo_full_name = repo["full_name"]
        project.github_default_branch = repo.get("default_branch")
        project.github_html_url = repo.get("html_url")
    branch = (auto_scan_branch or "").strip() or project.github_default_branch
    branches = _normalize_branches(monitored_branches, fallback=branch)
    project.auto_scan_branch = branches[0] if branches else branch
    project.monitored_branches_json = json.dumps(branches) if branches else None
    if project.auto_scan_on_push and not project.github_repo_full_name:
        raise HTTPException(status_code=400, detail="Auto-scan on push requires a linked GitHub repository.")
    if project.auto_scan_on_push:
        sync_project_webhook(db, user, project)
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


def update_project(
    db: Session,
    user: User,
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
) -> Project:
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
    if name is not None:
        project.name = name.strip()
    if description is not None:
        project.description = description.strip()
    if security_level is not None:
        if security_level not in {"basic", "standard", "strict"}:
            raise HTTPException(status_code=400, detail="Invalid security_level.")
        project.security_level = security_level
    if base_url is not None:
        if role != "owner":
            raise HTTPException(
                status_code=403,
                detail="Only the project owner can configure the live DAST target URL.",
            )
        cleaned_url = base_url.strip()
        if cleaned_url:
            try:
                cleaned_url = validate_dast_target_url(cleaned_url)
            except DastTargetBlockedError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        project.base_url = cleaned_url or None
    if criticality is not None:
        if criticality not in {"low", "medium", "high"}:
            raise HTTPException(status_code=400, detail="Invalid criticality.")
        project.criticality = criticality
    if notify_email_default is not None:
        project.notify_email_default = notify_email_default
    if notify_in_app_default is not None:
        project.notify_in_app_default = notify_in_app_default
    if auto_scan_on_push is not None:
        project.auto_scan_on_push = bool(auto_scan_on_push)
    if auto_scan_branch is not None:
        project.auto_scan_branch = auto_scan_branch.strip() or None
    if monitored_branches is not None:
        norm_branches = _normalize_branches(monitored_branches, fallback=project.auto_scan_branch or project.github_default_branch)
        project.monitored_branches_json = json.dumps(norm_branches) if norm_branches else None
        if norm_branches and auto_scan_branch is None:
            project.auto_scan_branch = norm_branches[0]
    elif auto_scan_branch is not None:
        existing_branches = project_monitored_branches(project)
        clean_b = auto_scan_branch.strip()
        if clean_b and clean_b not in existing_branches:
            project.monitored_branches_json = json.dumps(_normalize_branches([clean_b, *existing_branches]))
    if sla_critical_days is not None:
        project.sla_critical_days = max(1, int(sla_critical_days))
    if sla_high_days is not None:
        project.sla_high_days = max(1, int(sla_high_days))
    if sla_medium_days is not None:
        project.sla_medium_days = max(1, int(sla_medium_days))
    if sla_low_days is not None:
        project.sla_low_days = max(1, int(sla_low_days))
    if require_suppression_approval is not None:
        project.require_suppression_approval = bool(require_suppression_approval)
    if allow_developer_scans is not None:
        project.allow_developer_scans = bool(allow_developer_scans)
    if scan_options is not None:
        if not isinstance(scan_options, dict):
            raise HTTPException(status_code=400, detail="Invalid scan_options.")
        set_project_scan_options(
            project,
            engines=scan_options.get("engines"),
            path_excludes=scan_options.get("path_excludes"),
            fail_severity=scan_options.get("fail_severity"),
            scan_mode=scan_options.get("scan_mode"),
            scan_scope=scan_options.get("scan_scope"),
        )

    repo_changed = False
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
            except Exception as exc:  # noqa: BLE001
                logger.debug("GitHub webhook cleanup on unlink skipped: %s", exc)
        project.github_repo_id = None
        project.github_repo_full_name = None
        project.github_default_branch = None
        project.github_html_url = None
        project.auto_scan_branch = None
        _clear_webhook_fields(project)
        project.auto_scan_on_push = False
        repo_changed = True
    elif github_repo_id is not None:
        if project.owner_user_id != user.id:
            raise HTTPException(
                status_code=403,
                detail="Only the project owner can link or change the project's GitHub repository.",
            )
        # Tear down old hook before switching repos
        if project.github_webhook_id and project.github_repo_full_name:
            try:
                github_svc.delete_repo_webhook(
                    db, user, full_name=project.github_repo_full_name, hook_id=int(project.github_webhook_id)
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Old GitHub webhook teardown skipped: %s", exc)
            _clear_webhook_fields(project)
        repo = github_svc.verify_owned_repo(db, user, github_repo_id)
        project.github_repo_id = int(repo["id"])
        project.github_repo_full_name = repo["full_name"]
        project.github_default_branch = repo.get("default_branch")
        project.github_html_url = repo.get("html_url")
        if not project.auto_scan_branch:
            project.auto_scan_branch = project.github_default_branch
        repo_changed = True

    if not project.auto_scan_branch and project.github_default_branch:
        project.auto_scan_branch = project.github_default_branch

    if project.auto_scan_on_push and not project.github_repo_full_name:
        raise HTTPException(status_code=400, detail="Auto-scan on push requires a linked GitHub repository.")

    if auto_scan_on_push is not None or auto_scan_branch is not None or repo_changed:
        sync_project_webhook(db, github_svc.resolve_repo_owner_user(db, user, project), project)

    project.updated_at = utcnow()
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


def delete_project(db: Session, user: User, project_id: str) -> None:
    project = get_owned_project(db, user, project_id, allowed_roles={"owner"}, require_write=True)
    if project.github_webhook_id and project.github_repo_full_name:
        try:
            github_svc.delete_repo_webhook(
                db, user, full_name=project.github_repo_full_name, hook_id=int(project.github_webhook_id)
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("GitHub webhook teardown on delete skipped: %s", exc)
    for row in db.scalars(select(ProjectMember).where(ProjectMember.project_id == project.id)):
        db.delete(row)
    scans = list(db.scalars(select(Scan).where(Scan.project_id == project.id)))
    for scan in scans:
        for finding in db.scalars(select(Finding).where(Finding.scan_id == scan.id)):
            db.delete(finding)
        db.delete(scan)
    for row in db.scalars(select(ScanSbomArtifact).where(ScanSbomArtifact.project_id == project.id)):
        db.delete(row)
    for row in db.scalars(select(FindingSuppression).where(FindingSuppression.project_id == project.id)):
        db.delete(row)
    db.delete(project)
    db.commit()


def list_scans(
    db: Session,
    user: User,
    *,
    project_id: str | None = None,
    branch: str | None = None,
    limit: int = 50,
) -> list[tuple[Scan, str]]:
    query = (
        select(Scan, Project.name)
        .join(Project, Scan.project_id == Project.id)
        .where(_accessible_project_filter(db, user))
    )
    if project_id:
        query = query.where(Scan.project_id == project_id)
    if branch and branch.strip() and branch.strip().lower() != "all":
        query = query.where(Scan.ref == branch.strip())
    rows = db.execute(query.order_by(Scan.created_at.desc()).limit(min(max(limit, 1), 100))).all()
    return [(scan, name) for scan, name in rows]



def list_findings(
    db: Session,
    user: User,
    scan_id: str,
    *,
    is_kev: bool | None = None,
    min_epss: float | None = None,
    min_engines: int | None = None,
    category: str | None = None,
    sort_by: str = "priority",
) -> list[Finding]:
    scan, project = get_owned_scan(db, user, scan_id)
    expire_stale_suppressions(db, project.id)
    query = select(Finding).where(Finding.scan_id == scan_id)


    if is_kev is not None:
        query = query.where(Finding.is_kev.is_(is_kev))
    if min_epss is not None:
        query = query.where(Finding.epss_score.isnot(None), Finding.epss_score >= float(min_epss))
    if min_engines is not None:
        query = query.where(Finding.engine_count >= int(min_engines))
    if category:
        cat = category.strip().lower()
        query = query.where(Finding.vuln_family == cat)

    sev_rank = case(
        (Finding.severity == "critical", 5),
        (Finding.severity == "high", 4),
        (Finding.severity == "medium", 3),
        (Finding.severity == "low", 2),
        else_=1,
    )

    if sort_by == "severity":
        query = query.order_by(desc(sev_rank), desc(Finding.effective_priority_score), desc(Finding.risk_score))
    elif sort_by == "epss":
        query = query.order_by(
            desc(case((Finding.epss_score.is_(None), -1.0), else_=Finding.epss_score)),
            desc(Finding.effective_priority_score),
            desc(Finding.risk_score),
        )
    else:
        query = query.order_by(
            desc(Finding.effective_priority_score),
            desc(Finding.is_kev),
            desc(Finding.risk_score),
        )

    return list(db.scalars(query))


def get_scan_sbom(db: Session, user: User, project_id: str, scan_id: str) -> ScanSbomArtifact:
    project = get_owned_project(db, user, project_id)
    scan, scan_proj = get_owned_scan(db, user, scan_id)
    if scan_proj.id != project.id:
        raise HTTPException(status_code=404, detail="Scan not found in this project.")
    artifact = db.scalar(
        select(ScanSbomArtifact).where(
            ScanSbomArtifact.scan_id == scan.id,
            ScanSbomArtifact.project_id == project.id,
        )
    )
    if not artifact:
        raise HTTPException(status_code=404, detail="SBOM artifact not found for this scan.")
    return artifact


def public_scan_sbom(artifact: ScanSbomArtifact) -> dict:
    try:
        sbom_dict = json.loads(artifact.sbom_json or "{}")
    except json.JSONDecodeError:
        sbom_dict = {}
    analyzed = analyze_cyclonedx_sbom(sbom_dict)
    try:
        license_summary = json.loads(artifact.license_summary_json or "{}")
    except json.JSONDecodeError:
        license_summary = analyzed.license_summary

    return {
        "id": artifact.id,
        "scan_id": artifact.scan_id,
        "project_id": artifact.project_id,
        "spec_version": artifact.spec_version,
        "component_count": artifact.component_count,
        "policy_violations_count": artifact.policy_violations_count,
        "license_summary": license_summary,
        "components": analyzed.components,
        "created_at": artifact.created_at,
    }


def ensure_share_token(db: Session, user: User, scan_id: str) -> Scan:
    import secrets

    scan, _project = get_owned_scan(db, user, scan_id)
    if scan.status not in {"completed", "failed"}:
        raise HTTPException(status_code=400, detail="Share is available after the scan finishes.")
    if not scan.share_token:
        scan.share_token = secrets.token_urlsafe(24)
        db.add(scan)
        db.commit()
        db.refresh(scan)
    return scan


def revoke_share_token(db: Session, user: User, scan_id: str) -> Scan:
    scan, _project = get_owned_scan(db, user, scan_id)
    scan.share_token = None
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def get_shared_report(db: Session, token: str) -> dict:
    scan = db.scalar(select(Scan).where(Scan.share_token == token))
    if not scan:
        raise HTTPException(status_code=404, detail="Shared report not found.")
    project = db.get(Project, scan.project_id)
    findings = list(
        db.scalars(select(Finding).where(Finding.scan_id == scan.id).order_by(Finding.risk_score.desc()))
    )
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
    user: User,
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
) -> Scan:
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

    # Pre-flight owner GitHub authorization & ownership check before queuing Scan.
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

    # Quotas: per-user AND per-project concurrency + hourly rate (skip in test for deterministic suites).
    if enforce_quota and APP_ENV != "test":
        active = (
            db.scalar(
                select(func.count())
                .select_from(Scan)
                .where(
                    Scan.created_by_user_id == user.id,
                    Scan.status.in_(("queued", "running")),
                )
            )
            or 0
        )
        if active >= SCAN_CONCURRENT_LIMIT:
            raise HTTPException(
                status_code=429,
                detail=f"Too many scans in progress (limit {SCAN_CONCURRENT_LIMIT}). Wait for one to finish.",
            )
        project_active = (
            db.scalar(
                select(func.count())
                .select_from(Scan)
                .where(
                    Scan.project_id == project.id,
                    Scan.status.in_(("queued", "running")),
                )
            )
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

    # Prevent duplicate simultaneous active scans on the same branch.
    active_ref_target = clean_ref_arg or project.github_default_branch
    if resolved_source != "github_push":
        dup_query = select(Scan.id).where(
            Scan.project_id == project.id,
            Scan.status.in_(("queued", "running")),
        )
        if active_ref_target:
            dup_query = dup_query.where(Scan.ref == active_ref_target)
        else:
            dup_query = dup_query.where(Scan.ref.is_(None))
        if db.scalar(dup_query.limit(1)):
            label = active_ref_target or "default branch"
            raise HTTPException(
                status_code=409,
                detail=f"A scan for '{label}' is already in progress.",
            )

    level = security_level or project.security_level or "strict"
    if level not in {"basic", "standard", "strict"}:
        raise HTTPException(status_code=400, detail="Invalid security_level.")
    saved = project_scan_options(project)
    if scan_mode is not None:
        mode = scan_mode
    else:
        mode = saved.get("scan_mode") or "rules_plus_ai"
    if mode not in {"rules_only", "rules_plus_ai"}:
        raise HTTPException(status_code=400, detail="Invalid scan_mode.")
    if scan_scope is not None:
        scope = (scan_scope or "full").strip().lower()
    else:
        scope = (saved.get("scan_scope") or "full").strip().lower()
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
            raise HTTPException(
                status_code=400,
                detail="Select at least one scan engine.",
            )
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

    options = {
        "engines": chosen,
        "path_excludes": excludes,
        "fail_severity": fail,
    }

    sha = (commit_sha or "").strip() or None
    short = sha[:7] if sha else None

    eta = estimate_eta_seconds(
        security_level=level,
        scan_mode=mode,
        has_github=bool(project.github_repo_full_name),
        engines=chosen,
    )
    scan = Scan(
        project_id=project.id,
        created_by_user_id=user.id,
        target=resolved_target[:512],
        source=resolved_source[:32],
        status="queued",
        security_level=level,
        scan_mode=mode,
        scan_scope=scope,
        ref=clean_ref_arg,
        commit_sha=sha,
        commit_short=short,
        commit_message=(commit_message or "").strip()[:512] or None,
        commit_author=(commit_author or "").strip()[:256] or None,
        eta_seconds=eta,
        cancel_requested=False,
        options_json=json.dumps(options),
        progress_json=json.dumps(
            {
                "phase": "queued",
                "label": "Getting ready…",
                "percent": 0,
                "eta_remaining_seconds": eta,
                "eta_initial_seconds": eta,
                "logs": [{"t": utcnow().isoformat(), "msg": "Scan queued…"}],
                "findings_so_far": 0,
            }
        ),
        notify_email=project.notify_email_default if notify_email is None else notify_email,
        notify_in_app=project.notify_in_app_default if notify_in_app is None else notify_in_app,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    try:
        notif_svc.notify_scan_started(db, scan, project, user)
    except Exception as exc:
        logger.debug("Scan started notification skipped: %s", exc)
    if APP_ENV == "test":
        run_scan_job(scan.id)
        db.refresh(scan)
    else:
        enqueue_scan(scan.id)
    return scan


def create_multi_branch_scans(
    db: Session,
    user: User,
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
) -> list[Scan]:
    clean_refs = _normalize_branches(refs)
    if not clean_refs:
        raise HTTPException(status_code=400, detail="Select at least one branch to scan.")
    clean_refs = clean_refs[:8]
    scans: list[Scan] = []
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


def handle_github_push_event(db: Session, *, payload: dict, project: Project | None = None) -> dict:
    """Create a scan for push to any of the project's watched branches."""
    repo = payload.get("repository") or {}
    repo_id = repo.get("id")
    if repo_id is None:
        return {"ok": True, "skipped": "no_repo"}

    ref = str(payload.get("ref") or "")
    if not ref.startswith("refs/heads/"):
        return {"ok": True, "skipped": "not_branch"}
    branch = ref.removeprefix("refs/heads/")

    if project is None:
        project = db.scalar(
            select(Project).where(
                Project.github_repo_id == int(repo_id),
                Project.auto_scan_on_push.is_(True),
            )
        )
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

    existing = db.scalar(
        select(Scan).where(
            Scan.project_id == project.id,
            Scan.commit_sha == head,
            Scan.status.notin_(("failed", "cancelled")),
        ).limit(1)
    )
    if existing:
        return {"ok": True, "skipped": "duplicate", "scan_id": existing.id}

    owner = db.get(User, project.owner_user_id)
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


def cancel_scan(db: Session, user: User, scan_id: str) -> Scan:
    scan, project = get_owned_scan(db, user, scan_id, require_write=True)
    actor_role = get_project_role(db, user, project) or "developer"
    if actor_role == "developer" and not bool(getattr(project, "allow_developer_scans", False)):
        raise HTTPException(
            status_code=403,
            detail="Only project owners and security leads can cancel scans unless developer scans are enabled.",
        )
    if scan.status not in {"queued", "running"}:
        raise HTTPException(status_code=400, detail="Only queued or running scans can be cancelled.")
    scan.cancel_requested = True
    if scan.status == "queued":
        scan.status = "cancelled"
        scan.finished_at = utcnow()
        scan.progress_json = json.dumps(
            {"phase": "cancelled", "label": "Cancelled", "percent": 100, "eta_remaining_seconds": 0}
        )
        scan.eta_seconds = 0
        scan.error_message = "Scan cancelled by user."
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def update_finding_status(
    db: Session,
    user: User,
    finding_id: str,
    *,
    status: str,
    suppress: bool = False,
    reason: str | None = None,
    suppression_type: str = "false_positive",
    justification: str | None = None,
    expires_in_days: int | None = None,
    request_approval: bool = False,
) -> Finding:
    status = (status or "").strip().lower()
    if status not in VALID_FINDING_STATUS:
        raise HTTPException(status_code=400, detail="Invalid finding status.")
    finding = db.scalar(select(Finding).where(Finding.id == finding_id))
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    scan, project = get_owned_scan(db, user, finding.scan_id, require_write=True)
    role = get_project_role(db, user, project) or "developer"

    if not finding.fingerprint:
        finding.fingerprint = finding_fingerprint(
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

    if wants_suppression and finding.fingerprint:
        existing = db.scalar(
            select(FindingSuppression).where(
                FindingSuppression.project_id == project.id,
                FindingSuppression.fingerprint == finding.fingerprint,
            )
        )
        effective_reason = (justification or reason or "")[:512] or None
        effective_just = justification or reason or None

        if needs_two_person_review:
            if existing is None:
                supp_row = FindingSuppression(
                    project_id=project.id,
                    fingerprint=finding.fingerprint,
                    reason=effective_reason,
                    created_by_user_id=user.id,
                    status="pending_approval",
                    suppression_type=suppression_type or "risk_accepted",
                    justification=effective_just,
                    requested_by_user_id=user.id,
                    expires_at=expires_at,
                )
                db.add(supp_row)
            else:
                existing.status = "pending_approval"
                existing.suppression_type = suppression_type or existing.suppression_type
                existing.reason = effective_reason
                existing.justification = effective_just
                existing.requested_by_user_id = user.id
                existing.expires_at = expires_at
                db.add(existing)
            # Finding remains open/triage until approved by security_lead or owner
            if finding.status == "false_positive":
                finding.status = "open"
        else:
            now = utcnow()
            if existing is None:
                supp_row = FindingSuppression(
                    project_id=project.id,
                    fingerprint=finding.fingerprint,
                    reason=effective_reason,
                    created_by_user_id=user.id,
                    status="approved",
                    suppression_type=suppression_type or "false_positive",
                    justification=effective_just,
                    requested_by_user_id=user.id,
                    reviewed_by_user_id=user.id,
                    reviewed_at=now,
                    expires_at=expires_at,
                )
                db.add(supp_row)
            else:
                existing.status = "approved"
                existing.suppression_type = suppression_type or existing.suppression_type
                existing.reason = effective_reason
                existing.justification = effective_just
                existing.reviewed_by_user_id = user.id
                existing.reviewed_at = now
                existing.expires_at = expires_at
                db.add(existing)
            finding.status = status
    else:
        finding.status = status

    db.add(finding)
    db.commit()
    db.refresh(finding)
    return finding


def suppress_finding(db: Session, user: User, finding_id: str, *, reason: str | None = None) -> Finding:
    return update_finding_status(
        db,
        user,
        finding_id,
        status="false_positive",
        suppress=True,
        reason=reason,
        justification=reason,
    )



def compare_scans(db: Session, user: User, project_id: str, *, scan_a: str, scan_b: str) -> dict:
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

    def _map(scan: Scan) -> dict[str, Finding]:
        out: dict[str, Finding] = {}
        for f in db.scalars(select(Finding).where(Finding.scan_id == scan.id)):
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


def list_project_git_refs(db: Session, user: User, project_id: str) -> dict:
    project = get_owned_project(db, user, project_id)
    if not project.github_repo_full_name:
        raise HTTPException(status_code=400, detail="Project has no linked GitHub repository.")
    repo_owner = github_svc.resolve_repo_owner_user(db, user, project)
    return github_svc.list_repo_refs(db, repo_owner, project.github_repo_full_name)


def list_project_branches(db: Session, user: User, project_id: str) -> dict:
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

    scans = list(
        db.scalars(
            select(Scan)
            .where(Scan.project_id == project.id)
            .order_by(Scan.created_at.desc())
            .limit(200)
        ).all()
    )
    latest_by_branch: dict[str, Scan] = {}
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
            summary_raw = None
            if latest.summary_json:
                try:
                    summary_raw = json.loads(latest.summary_json)
                except Exception:
                    summary_raw = None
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


def workspace_dashboard(db: Session, user: User) -> dict:
    projects_with_roles = list_projects_with_roles(db, user)
    projects = [p for p, _role, _st in projects_with_roles]
    access_filter = _accessible_project_filter(db, user)
    week_ago = utcnow() - timedelta(days=7)
    scans_week = (
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .join(Project, Scan.project_id == Project.id)
            .where(access_filter, Scan.created_at >= week_ago)
        )
        or 0
    )
    findings_open = (
        db.scalar(
            select(func.count())
            .select_from(Finding)
            .join(Scan, Finding.scan_id == Scan.id)
            .join(Project, Scan.project_id == Project.id)
            .where(access_filter, Finding.status == "open")
        )
        or 0
    )
    recent = list_scans(db, user, limit=15)
    github = github_svc.connection_status(db, user)
    return {
        "totals": {
            "projects": len(projects),
            "scans_this_week": scans_week,
            "open_findings": findings_open,
        },
        "github": github,
        "recent_scans": [public_scan(scan, name) for scan, name in recent],
        "projects": [public_project(p, my_role=r, my_invite_status=st) for p, r, st in projects_with_roles[:6]],
        "charts": _dashboard_charts(db, user),
    }


# ============================================================================
# Phase 6B / Extended: GitHub-Style Directory Search, Invites, Live Status, RBAC
# ============================================================================


def _mask_email_hint(email: str) -> str:
    local, _, domain = (email or "").partition("@")
    if not domain:
        return "***"
    prefix = local[:2] if len(local) > 2 else local[:1]
    return f"{prefix}***@{domain}"


def search_workspace_users(
    db: Session,
    actor: User,
    *,
    query: str,
    project_id: str | None = None,
    limit: int = 8,
) -> list[dict]:
    clean_q = (query or "").strip().lstrip("@")
    if len(clean_q) < 2:
        return []
    limit = min(max(limit, 1), 20)
    pattern = f"%{clean_q}%"
    candidates = list(
        db.scalars(
            select(User)
            .where(
                User.status == "active",
                User.role != "admin",
                User.id != actor.id,
                or_(
                    User.username.ilike(pattern),
                    User.display_name.ilike(pattern),
                    User.email.ilike(pattern),
                ),
            )
            .order_by(User.display_name.asc())
            .limit(limit * 2)
        ).all()
    )

    member_map: dict[str, ProjectMember] = {}
    owner_id: str | None = None
    if project_id:
        proj = get_owned_project(db, actor, project_id)
        owner_id = proj.owner_user_id
        for m in db.scalars(select(ProjectMember).where(ProjectMember.project_id == proj.id)).all():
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
                "existing_invite_status": getattr(existing, "invite_status", None) if existing else None,
            }
        )
        if len(out) >= limit:
            break
    return out


def _serialize_project_member(project_id: str, member: ProjectMember, user_row: User) -> dict:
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


def list_project_members(db: Session, user: User, project_id: str) -> list[dict]:
    project = get_owned_project(db, user, project_id)
    owner_user = db.scalar(select(User).where(User.id == project.owner_user_id))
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

    members = list(
        db.scalars(
            select(ProjectMember)
            .where(ProjectMember.project_id == project.id)
            .order_by(ProjectMember.created_at.asc())
        ).all()
    )
    for m in members:
        u = db.scalar(select(User).where(User.id == m.user_id))
        if not u or u.id == project.owner_user_id:
            continue
        items.append(_serialize_project_member(project.id, m, u))
    return items


def add_or_update_project_member(
    db: Session,
    actor: User,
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

    target_user: User | None = None
    if user_id:
        target_user = db.scalar(select(User).where(User.id == user_id.strip()))
    elif email and "@" in email.strip() and not email.strip().startswith("@"):
        target_user = db.scalar(select(User).where(func.lower(User.email) == email.strip().lower()))
    elif username or (email and email.strip().startswith("@")):
        handle = (username or email or "").strip().lstrip("@").lower()
        if handle:
            target_user = db.scalar(select(User).where(func.lower(User.username) == handle))

    if not target_user:
        raise HTTPException(status_code=404, detail="Target user not found. Pick an active verified user.")
    if target_user.status != "active":
        raise HTTPException(status_code=400, detail="Target user account is not active.")
    if target_user.id == project.owner_user_id:
        raise HTTPException(status_code=400, detail="User is already the project owner.")

    now = utcnow()
    existing = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == target_user.id,
        )
    )
    prev_status = getattr(existing, "invite_status", "accepted") if existing is not None else None
    is_new_or_reinvite = existing is None or prev_status == "declined"
    next_status = (
        "pending"
        if (require_acceptance and is_new_or_reinvite)
        else (getattr(existing, "invite_status", "accepted") if existing and require_acceptance else "accepted")
    )
    should_send_invite_email = is_new_or_reinvite or prev_status == "pending" or next_status == "pending"

    if existing is None:
        existing = ProjectMember(
            project_id=project.id,
            user_id=target_user.id,
            role=norm_role,
            invite_status=next_status,
            added_by_user_id=actor.id,
            invited_at=now,
            responded_at=None if next_status == "pending" else now,
        )
        db.add(existing)
    else:
        existing.role = norm_role
        existing.invite_status = next_status
        existing.added_by_user_id = actor.id
        if next_status == "pending":
            existing.invited_at = now
            existing.responded_at = None
        db.add(existing)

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
    db.refresh(existing)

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
            "project_member_id": existing.id,
            "role": norm_role,
            "invite_status": next_status,
        },
    )
    workspace_broadcaster.broadcast_project_members_updated(
        db, project.id, extra_user_ids={target_user.id, actor.id}
    )

    return _serialize_project_member(project.id, existing, target_user)


def update_project_member_role(
    db: Session,
    actor: User,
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
    member = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == member_user_id,
        )
    )
    if not member:
        raise HTTPException(status_code=404, detail="Project member not found.")
    if (norm_role == "security_lead" or member.role == "security_lead") and actor_role != "owner":
        raise HTTPException(status_code=403, detail="Only the project owner can change Security Lead roles.")
    if member.user_id == actor.id:
        raise HTTPException(status_code=403, detail="You cannot modify your own project role.")

    target_user = db.get(User, member_user_id)
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found.")

    member.role = norm_role
    if resend_invite and getattr(member, "invite_status", "accepted") in {"declined", "pending"}:
        member.invite_status = "pending"
        member.invited_at = utcnow()
        member.responded_at = None
        member.added_by_user_id = actor.id
    db.add(member)

    actor_handle = f"@{actor.username}" if getattr(actor, "username", None) else actor.display_name
    role_label = norm_role.replace("_", " ").title()
    if resend_invite and getattr(member, "invite_status", "accepted") == "pending":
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
            "invite_status": member.invite_status,
            "resend_invite": resend_invite,
        },
    )
    db.commit()
    db.refresh(member)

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
            if member.invite_status == "accepted"
            else f"/user/invites/{project.id}"
        ),
        action_label="Open project" if member.invite_status == "accepted" else "Review invite",
        metadata={
            "project_id": project.id,
            "project_name": project.name,
            "project_member_id": member.id,
            "role": norm_role,
            "invite_status": member.invite_status,
        },
    )
    workspace_broadcaster.broadcast_project_members_updated(
        db, project.id, extra_user_ids={target_user.id, actor.id}
    )
    return _serialize_project_member(project.id, member, target_user)


def respond_to_project_invite(
    db: Session,
    user: User,
    project_id: str,
    *,
    decision: str,
) -> dict:
    norm = (decision or "").strip().lower()
    if norm not in {"accepted", "declined"}:
        raise HTTPException(status_code=400, detail="Decision must be 'accepted' or 'declined'.")
    project = db.scalar(select(Project).where(Project.id == project_id))
    if not project:
        raise HTTPException(status_code=404, detail="Project invitation not found.")
    member = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == user.id,
        )
    )
    if not member:
        raise HTTPException(status_code=404, detail="Project invitation not found.")

    now = utcnow()
    member.invite_status = norm
    member.responded_at = now
    db.add(member)

    # Mark matching invite notifications read and stamp invite_status so UI updates immediately.
    invite_notifs = list(
        db.scalars(
            select(AppNotification).where(
                AppNotification.user_id == user.id,
                AppNotification.project_id == project.id,
                AppNotification.category == "team_invite",
            )
        ).all()
    )
    for n in invite_notifs:
        if n.read_at is None:
            n.read_at = now
        try:
            meta = json.loads(n.metadata_json or "{}") if n.metadata_json else {}
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
        meta["invite_status"] = norm
        n.metadata_json = json.dumps(meta)
        db.add(n)

    record_audit_event(
        db,
        action=f"project.invite.{norm}",
        actor_user_id=user.id,
        target_user_id=member.added_by_user_id or project.owner_user_id,
        metadata={"project_id": project.id, "role": member.role, "invite_status": norm},
    )
    db.commit()
    db.refresh(member)

    user_handle = f"@{user.username}" if getattr(user, "username", None) else user.display_name
    inviter_id = member.added_by_user_id or project.owner_user_id
    role_label = (member.role or "developer").replace("_", " ").title()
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
            "role": member.role,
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
    return _serialize_project_member(project.id, member, user)


def list_pending_invites_for_user(db: Session, user: User) -> list[dict]:
    rows = db.execute(
        select(ProjectMember, Project)
        .join(Project, ProjectMember.project_id == Project.id)
        .where(
            ProjectMember.user_id == user.id,
            ProjectMember.invite_status == "pending",
        )
        .order_by(ProjectMember.invited_at.desc())
    ).all()
    inviter_ids = {m.added_by_user_id or p.owner_user_id for m, p in rows}
    inviters = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(inviter_ids))).all()}
        if inviter_ids
        else {}
    )
    out: list[dict] = []
    for m, p in rows:
        inviter = inviters.get(m.added_by_user_id or p.owner_user_id)
        out.append(
            {
                "id": m.id,
                "project_id": p.id,
                "project_name": p.name,
                "github_repo_full_name": p.github_repo_full_name,
                "role": m.role,
                "invite_status": m.invite_status,
                "invited_at": to_iso_utc(getattr(m, "invited_at", None) or m.created_at),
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


def get_project_invite_detail(db: Session, user: User, project_id: str) -> dict:
    project = db.scalar(select(Project).where(Project.id == project_id))
    if not project:
        raise HTTPException(status_code=404, detail="Project invitation not found.")
    member = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == user.id,
        )
    )
    if not member:
        raise HTTPException(status_code=404, detail="Project invitation not found.")
    inviter = db.get(User, member.added_by_user_id or project.owner_user_id)
    return {
        "id": member.id,
        "project_id": project.id,
        "project_name": project.name,
        "project_description": project.description or "",
        "github_repo_full_name": project.github_repo_full_name,
        "role": member.role,
        "invite_status": getattr(member, "invite_status", "accepted") or "accepted",
        "invited_at": to_iso_utc(getattr(member, "invited_at", None) or member.created_at),
        "responded_at": to_iso_utc(getattr(member, "responded_at", None))
        if getattr(member, "responded_at", None)
        else None,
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
    actor: User,
    project_id: str,
    member_user_id: str,
) -> None:
    project = get_owned_project(db, actor, project_id, allowed_roles={"owner"}, require_write=True)
    member = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == member_user_id,
        )
    )
    if not member:
        raise HTTPException(status_code=404, detail="Project member not found.")

    db.delete(member)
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


def public_suppression(row: FindingSuppression) -> dict:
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


def list_project_suppressions(db: Session, user: User, project_id: str) -> list[dict]:
    project = get_owned_project(db, user, project_id)
    expire_stale_suppressions(db, project.id)
    rows = list(
        db.scalars(
            select(FindingSuppression)
            .where(FindingSuppression.project_id == project.id)
            .order_by(FindingSuppression.created_at.desc())
        ).all()
    )
    return [public_suppression(r) for r in rows]


def review_finding_suppression(
    db: Session,
    reviewer: User,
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

    supp = db.scalar(
        select(FindingSuppression).where(
            FindingSuppression.id == suppression_id,
            FindingSuppression.project_id == project.id,
        )
    )
    if not supp:
        raise HTTPException(status_code=404, detail="Suppression record not found.")

    now = utcnow()
    supp.status = norm_decision
    supp.reviewed_by_user_id = reviewer.id
    supp.reviewed_at = now
    if review_note:
        supp.reason = review_note[:512]
    if expires_in_days is not None and int(expires_in_days) > 0:
        supp.expires_at = now + timedelta(days=int(expires_in_days))

    db.add(supp)

    # Apply decision across project scans matching this fingerprint
    scan_ids = list(db.scalars(select(Scan.id).where(Scan.project_id == project.id)).all())
    if scan_ids and supp.fingerprint:
        matching_findings = list(
            db.scalars(
                select(Finding).where(
                    Finding.scan_id.in_(scan_ids),
                    Finding.fingerprint == supp.fingerprint,
                )
            ).all()
        )
        for f in matching_findings:
            if norm_decision == "approved":
                f.status = "false_positive"
            elif norm_decision == "rejected" and f.status == "false_positive":
                f.status = "open"
            db.add(f)

    record_audit_event(
        db,
        action="finding.suppression.reviewed",
        actor_user_id=reviewer.id,
        target_user_id=supp.requested_by_user_id or supp.created_by_user_id,
        metadata={
            "project_id": project.id,
            "suppression_id": supp.id,
            "fingerprint": supp.fingerprint,
            "decision": norm_decision,
        },
    )
    db.commit()
    db.refresh(supp)
    return public_suppression(supp)

































































































































































































































































































