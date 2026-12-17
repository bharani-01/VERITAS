"""Append-only Scans, Rule Catalog, Threat Intel, Findings, Suppressions & SBOM repository."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.time import ensure_utc, utcnow
from app.models.workspace_v2 import (
    CveIntelVersion,
    FindingAiTriage,
    FindingCountermeasure,
    FindingEngineDetection,
    FindingOccurrence,
    FindingRemediationPr,
    FindingWorkflowHistory,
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
from app.services.state_history import append_state_history
from app.services.store_common import (
    CveIntelView,
    FindingView,
    SbomView,
    ScanView,
    SuppressionView,
    ensure_blob,
    next_version,
)


def _load_blob_dict(db: Session, sha: str | None) -> dict | None:
    if not sha:
        return None
    blob = db.get(RawPayloadBlob, sha)
    if blob and isinstance(blob.payload_json, dict):
        return blob.payload_json
    return None


def _load_blob_list(db: Session, sha: str | None) -> list:
    if not sha:
        return []
    blob = db.get(RawPayloadBlob, sha)
    if blob and isinstance(blob.payload_json, list):
        return blob.payload_json
    return []


def _hydrate_scan(db: Session, row: Any) -> ScanView:
    sid = row["id"]
    engines = list(
        db.scalars(
            select(ScanEngineSelection.engine_name)
            .where(ScanEngineSelection.scan_id == sid)
            .order_by(ScanEngineSelection.engine_name.asc())
        ).all()
    ) or list(ALL_ENGINES)
    excludes = list(
        db.scalars(
            select(ScanPathExcludeSnapshot.glob_pattern).where(ScanPathExcludeSnapshot.scan_id == sid)
        ).all()
    )

    latest_state = db.scalar(
        select(ScanStateHistory)
        .where(ScanStateHistory.scan_id == sid)
        .order_by(ScanStateHistory.version_seq.desc())
        .limit(1)
    )
    summary = _load_blob_dict(db, latest_state.summary_blob_sha256 if latest_state else None)
    risk = _load_blob_dict(db, latest_state.risk_summary_blob_sha256 if latest_state else None)

    live_prog = db.get(ScanLiveProgress, sid)
    progress = live_prog.progress_json if live_prog and isinstance(live_prog.progress_json, dict) else None

    latest_cm = db.scalar(
        select(ScanCommitContext)
        .where(ScanCommitContext.scan_id == sid)
        .order_by(ScanCommitContext.version_seq.desc())
        .limit(1)
    )
    git_hist = _load_blob_list(db, latest_cm.history_blob_sha256 if latest_cm else None)

    return ScanView(
        id=sid,
        project_id=row["project_id"],
        created_by_user_id=row["created_by_user_id"],
        target=row["target"],
        source=row["source"],
        status=row["status"],
        security_level=row["security_level"],
        scan_mode=row["scan_mode"],
        scan_scope=row["scan_scope"],
        ref=row["ref"],
        commit_sha=row["commit_sha"],
        commit_short=row["commit_short"],
        commit_message=row["commit_message"],
        commit_author=row["commit_author"],
        git_history=git_hist,
        share_token=row["share_token"],
        progress=progress,
        eta_seconds=row["eta_seconds"],
        error_message=row["error_message"],
        summary=summary,
        risk_summary=risk,
        raw_findings_count=int(row["raw_findings_count"] or 0),
        correlated_findings_count=int(row["correlated_findings_count"] or 0),
        kev_findings_count=int(row["kev_findings_count"] or 0),
        notify_email=bool(row["notify_email"]),
        notify_in_app=bool(row["notify_in_app"]),
        cancel_requested=bool(row["cancel_requested"]),
        engines=engines,
        path_excludes=excludes,
        fail_severity=row["fail_severity"] or "off",
        started_at=ensure_utc(row["started_at"]) if row["started_at"] else None,
        finished_at=ensure_utc(row["finished_at"]) if row["finished_at"] else None,
        created_at=ensure_utc(row["created_at"]) or utcnow(),
    )


def get_scan(db: Session, scan_id: str) -> ScanView | None:
    row = db.execute(
        text("SELECT * FROM v_scans_current WHERE id = :sid"),
        {"sid": scan_id},
    ).mappings().first()
    return _hydrate_scan(db, row) if row else None


def get_scan_by_share_token(db: Session, token: str) -> ScanView | None:
    row = db.execute(
        text("SELECT * FROM v_scans_current WHERE share_token = :tok"),
        {"tok": token},
    ).mappings().first()
    return _hydrate_scan(db, row) if row else None


def list_scans(
    db: Session,
    *,
    project_ids: list[str] | None = None,
    project_id: str | None = None,
    branch: str | None = None,
    status_in: list[str] | None = None,
    limit: int = 50,
) -> list[ScanView]:
    sql = "SELECT * FROM v_scans_current WHERE 1=1"
    params: dict[str, Any] = {}
    if project_id:
        sql += " AND project_id = :pid"
        params["pid"] = project_id
    elif project_ids is not None:
        if not project_ids:
            return []
        placeholders = ", ".join(f":pid_{i}" for i in range(len(project_ids)))
        for i, pid in enumerate(project_ids):
            params[f"pid_{i}"] = pid
        sql += f" AND project_id IN ({placeholders})"
    if branch and branch != "all":
        sql += " AND ref = :ref"
        params["ref"] = branch.strip()
    if status_in:
        placeholders = ", ".join(f":st_{i}" for i in range(len(status_in)))
        for i, st in enumerate(status_in):
            params[f"st_{i}"] = st
        sql += f" AND status IN ({placeholders})"
    sql += " ORDER BY created_at DESC LIMIT :lim"
    params["lim"] = min(max(1, int(limit)), 500)
    rows = db.execute(text(sql), params).mappings().all()
    return [_hydrate_scan(db, r) for r in rows]


def create_scan(
    db: Session,
    *,
    project_id: str,
    created_by_user_id: str,
    target: str,
    source: str = "manual",
    security_level: str = "strict",
    scan_mode: str = "rules_plus_ai",
    scan_scope: str = "full",
    ref: str | None = None,
    fail_severity: str = "off",
    notify_email: bool = True,
    notify_in_app: bool = True,
    eta_seconds: int | None = None,
    engines: list[str] | None = None,
    path_excludes: list[str] | None = None,
    status: str = "queued",
    progress: dict | None = None,
    commit_sha: str | None = None,
    commit_short: str | None = None,
    commit_message: str | None = None,
    commit_author: str | None = None,
    scan_id: str | None = None,
    commit: bool = True,
) -> ScanView:
    now = utcnow()
    sid = scan_id or str(uuid4())
    db.add(
        ScanHub(
            id=sid,
            project_id=project_id,
            created_by_user_id=created_by_user_id,
            target=target[:512],
            source=source[:32],
            security_level=security_level,
            scan_mode=scan_mode,
            scan_scope=scan_scope,
            ref=ref[:128] if ref else None,
            fail_severity=fail_severity,
            notify_email=bool(notify_email),
            notify_in_app=bool(notify_in_app),
            eta_seconds=eta_seconds,
            created_at=now,
        )
    )
    db.flush()
    for eng in engines or list(ALL_ENGINES):
        db.add(ScanEngineSelection(scan_id=sid, engine_name=eng[:48]))
    for ex in path_excludes or []:
        db.add(ScanPathExcludeSnapshot(scan_id=sid, glob_pattern=ex[:128]))
    if commit_sha or commit_short or commit_message or commit_author:
        db.add(
            ScanCommitContext(
                scan_id=sid,
                version_seq=1,
                commit_sha=commit_sha,
                commit_short=commit_short,
                commit_message=commit_message[:512] if commit_message else None,
                commit_author=commit_author[:256] if commit_author else None,
                recorded_at=now,
            )
        )
    db.add(
        ScanStateHistory(
            scan_id=sid,
            version_seq=1,
            status=status,
            eta_seconds=eta_seconds,
            actor_user_id=created_by_user_id,
            recorded_at=now,
        )
    )
    if progress is not None:
        db.add(ScanLiveProgress(scan_id=sid, progress_json=progress, updated_at=now))
    append_state_history(
        db,
        entity_type="scan",
        entity_id=sid,
        version_seq=1,
        prev_status=None,
        next_status=status,
        changed_fields={"project_id": project_id, "ref": ref, "source": source},
        reason="scan_created",
        actor_user_id=created_by_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    created = get_scan(db, sid)
    assert created is not None
    return created


def upsert_scan_progress(db: Session, scan_id: str, progress: dict[str, Any], *, commit: bool = True) -> None:
    row = db.get(ScanLiveProgress, scan_id)
    now = utcnow()
    if row is None:
        db.add(ScanLiveProgress(scan_id=scan_id, progress_json=progress, updated_at=now))
    else:
        row.progress_json = progress
        row.updated_at = now
        db.add(row)
    if commit:
        db.commit()
    else:
        db.flush()


def append_scan_commit_context(
    db: Session,
    scan_id: str,
    *,
    commit_sha: str | None = None,
    commit_short: str | None = None,
    commit_message: str | None = None,
    commit_author: str | None = None,
    history: list[dict] | None = None,
    commit: bool = True,
) -> None:
    seq = next_version(db, ScanCommitContext.version_seq, ScanCommitContext.scan_id, scan_id)
    blob = ensure_blob(db, history) if history else None
    db.add(
        ScanCommitContext(
            scan_id=scan_id,
            version_seq=seq,
            commit_sha=commit_sha,
            commit_short=commit_short,
            commit_message=commit_message[:512] if commit_message else None,
            commit_author=commit_author[:256] if commit_author else None,
            history_blob_sha256=blob.sha256_hash if blob else None,
            recorded_at=utcnow(),
        )
    )
    if commit:
        db.commit()
    else:
        db.flush()


def append_scan_state(
    db: Session,
    scan_id: str,
    *,
    status: str | None = None,
    error_message: str | None = None,
    clear_error: bool = False,
    cancel_requested: bool | None = None,
    raw_findings_count: int | None = None,
    correlated_findings_count: int | None = None,
    kev_findings_count: int | None = None,
    findings_count: int | None = None,
    max_risk: float | None = None,
    summary: dict | None = None,
    risk_summary: dict | None = None,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    clear_finished_at: bool = False,
    eta_seconds: int | None = None,
    actor_user_id: str | None = None,
    reason: str | None = None,
    commit: bool = True,
) -> ScanView | None:
    cur_state = db.scalar(
        select(ScanStateHistory)
        .where(ScanStateHistory.scan_id == scan_id)
        .order_by(ScanStateHistory.version_seq.desc())
        .limit(1)
    )
    if not cur_state:
        return None
    seq = cur_state.version_seq + 1
    now = utcnow()
    sum_blob = ensure_blob(db, summary) if summary is not None else None
    risk_blob = ensure_blob(db, risk_summary) if risk_summary is not None else None

    next_status = status if status is not None else cur_state.status
    row = ScanStateHistory(
        scan_id=scan_id,
        version_seq=seq,
        status=next_status,
        error_message=None if clear_error else (error_message if error_message is not None else cur_state.error_message),
        cancel_requested=(
            cur_state.cancel_requested if cancel_requested is None else bool(cancel_requested)
        ),
        raw_findings_count=(
            cur_state.raw_findings_count if raw_findings_count is None else int(raw_findings_count)
        ),
        correlated_findings_count=(
            cur_state.correlated_findings_count
            if correlated_findings_count is None
            else int(correlated_findings_count)
        ),
        kev_findings_count=(
            cur_state.kev_findings_count if kev_findings_count is None else int(kev_findings_count)
        ),
        findings_count=cur_state.findings_count if findings_count is None else int(findings_count),
        max_risk=cur_state.max_risk if max_risk is None else float(max_risk),
        summary_blob_sha256=(sum_blob.sha256_hash if sum_blob else cur_state.summary_blob_sha256),
        risk_summary_blob_sha256=(risk_blob.sha256_hash if risk_blob else cur_state.risk_summary_blob_sha256),
        started_at=started_at if started_at is not None else cur_state.started_at,
        finished_at=None if clear_finished_at else (finished_at if finished_at is not None else cur_state.finished_at),
        eta_seconds=eta_seconds if eta_seconds is not None else cur_state.eta_seconds,
        actor_user_id=actor_user_id,
        recorded_at=now,
    )
    db.add(row)
    db.flush()

    by_sev = (summary or {}).get("by_severity") or (risk_summary or {}).get("by_severity")
    if isinstance(by_sev, dict):
        for sev, cnt in by_sev.items():
            db.add(ScanSeverityCount(scan_state_id=row.id, severity=str(sev)[:16], count=int(cnt or 0)))

    if next_status != cur_state.status or cancel_requested:
        append_state_history(
            db,
            entity_type="scan",
            entity_id=scan_id,
            version_seq=seq,
            prev_status=cur_state.status,
            next_status=next_status,
            changed_fields={
                "cancel_requested": row.cancel_requested,
                "findings_count": row.findings_count,
            },
            reason=reason or next_status,
            actor_user_id=actor_user_id,
            valid_from=now,
        )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_scan(db, scan_id)


def append_scan_share(
    db: Session,
    scan_id: str,
    *,
    share_token: str | None,
    is_revoked: bool = False,
    actor_user_id: str | None = None,
    commit: bool = True,
) -> ScanView | None:
    seq = next_version(db, ScanShareVersion.version_seq, ScanShareVersion.scan_id, scan_id)
    now = utcnow()
    db.add(
        ScanShareVersion(
            scan_id=scan_id,
            version_seq=seq,
            share_token=share_token,
            is_revoked=bool(is_revoked),
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="scan_share",
        entity_id=scan_id,
        version_seq=seq,
        prev_status=None,
        next_status="revoked" if is_revoked else "shared",
        reason="scan_share_updated",
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_scan(db, scan_id)


# ============================================================================
# Vulnerability Rule Catalog, Findings, Triage & Remediation PRs (3NF + Append-Only)
# ============================================================================


def get_or_create_vuln_rule(
    db: Session,
    *,
    engine: str,
    rule_id: str | None,
    vuln_family: str,
    cwe: str | None,
    owasp_category: str | None,
    default_title: str | None = None,
) -> VulnRuleCatalog:
    stmt = select(VulnRuleCatalog).where(
        VulnRuleCatalog.engine == (engine or "unknown")[:32],
        VulnRuleCatalog.rule_id == rule_id,
        VulnRuleCatalog.vuln_family == (vuln_family or "other")[:32],
        VulnRuleCatalog.cwe == cwe,
        VulnRuleCatalog.owasp_category == owasp_category,
    )
    existing = db.scalar(stmt)
    if existing:
        return existing
    rule = VulnRuleCatalog(
        engine=(engine or "unknown")[:32],
        rule_id=rule_id[:256] if rule_id else None,
        vuln_family=(vuln_family or "other")[:32],
        cwe=cwe[:32] if cwe else None,
        owasp_category=owasp_category[:64] if owasp_category else None,
        default_title=default_title[:512] if default_title else None,
        created_at=utcnow(),
    )
    db.add(rule)
    db.flush()
    return rule


def _hydrate_finding(db: Session, row: Any) -> FindingView:
    fid = row["id"]
    engines = list(
        db.scalars(
            select(FindingEngineDetection.engine_name)
            .where(FindingEngineDetection.finding_id == fid)
            .order_by(FindingEngineDetection.engine_name.asc())
        ).all()
    )
    if not engines:
        engines = [row["engine"] or "unknown"]

    latest_ai = db.scalar(
        select(FindingAiTriage)
        .where(FindingAiTriage.finding_id == fid)
        .order_by(FindingAiTriage.version_seq.desc())
        .limit(1)
    )
    countermeasures: list[dict] | None = None
    if latest_ai:
        cm_rows = list(
            db.scalars(
                select(FindingCountermeasure)
                .where(FindingCountermeasure.triage_id == latest_ai.id)
                .order_by(FindingCountermeasure.item_order.asc())
            ).all()
        )
        if cm_rows:
            countermeasures = [{"title": c.title, "steps": c.steps_json or []} for c in cm_rows]
        elif latest_ai.countermeasures_blob_sha256:
            loaded = _load_blob_list(db, latest_ai.countermeasures_blob_sha256)
            countermeasures = loaded if loaded else None

    raw_blob_sha = row.get("raw_payload_sha256") if hasattr(row, "get") else None
    raw_payload = _load_blob_dict(db, raw_blob_sha) if raw_blob_sha else None

    return FindingView(
        id=fid,
        scan_id=row["scan_id"],
        engine=row["engine"],
        rule_id=row["rule_id"],
        vuln_family=row["vuln_family"],
        cwe=row["cwe"],
        owasp_category=row["owasp_category"],
        cve_id=row["cve_id"],
        matched_engines=engines,
        engine_count=int(row["engine_count"] or len(engines)),
        confidence_level=row["confidence_level"] or "medium",
        epss_score=row["epss_score"],
        epss_percentile=row["epss_percentile"],
        is_kev=bool(row["is_kev"]),
        kev_due_date=row["kev_due_date"],
        effective_priority_score=float(row["effective_priority_score"] or 0.0),
        sla_due_at=ensure_utc(row["sla_due_at"]) if row["sla_due_at"] else None,
        severity=row["severity"],
        title=row["title"],
        message=row["message"],
        file_path=row["file_path"],
        line_start=row["line_start"],
        line_end=row["line_end"],
        snippet=row["snippet"],
        risk_score=float(row["risk_score"] or 0.0),
        status=row["status"] or "open",
        fingerprint=row["fingerprint"],
        ai_verdict=row["ai_verdict"],
        ai_rationale=row["ai_rationale"],
        countermeasures=countermeasures,
        remediation_pr_url=row["remediation_pr_url"],
        remediation_pr_number=row["remediation_pr_number"],
        remediation_branch=row["remediation_branch"],
        remediation_pr_state=row["remediation_pr_state"],
        remediation_created_at=(
            ensure_utc(row["remediation_created_at"]) if row["remediation_created_at"] else None
        ),
        created_at=ensure_utc(row["created_at"]) or utcnow(),
        raw_payload=raw_payload,
    )


def get_finding(db: Session, finding_id: str) -> FindingView | None:
    row = db.execute(
        text("SELECT * FROM v_findings_current WHERE id = :fid"),
        {"fid": finding_id},
    ).mappings().first()
    return _hydrate_finding(db, row) if row else None


def list_scan_findings(
    db: Session,
    scan_id: str,
    *,
    is_kev: bool | None = None,
    min_epss: float | None = None,
    min_engines: int | None = None,
    category: str | None = None,
    severity: str | None = None,
    status_filter: str | None = None,
    sort_by: str = "priority",
) -> list[FindingView]:
    sql = "SELECT * FROM v_findings_current WHERE scan_id = :sid"
    params: dict[str, Any] = {"sid": scan_id}
    if is_kev is not None:
        sql += " AND is_kev = :kev"
        params["kev"] = bool(is_kev)
    if min_epss is not None:
        sql += " AND epss_score IS NOT NULL AND epss_score >= :me"
        params["me"] = float(min_epss)
    if min_engines is not None:
        sql += " AND engine_count >= :meng"
        params["meng"] = int(min_engines)
    if category:
        sql += " AND (LOWER(vuln_family) = :cat OR LOWER(engine) = :cat)"
        params["cat"] = category.strip().lower()
    if severity:
        sql += " AND LOWER(severity) = :sev"
        params["sev"] = severity.strip().lower()
    if status_filter:
        sql += " AND LOWER(status) = :st"
        params["st"] = status_filter.strip().lower()

    sev_rank = (
        "CASE LOWER(severity) "
        "WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END"
    )
    if sort_by == "severity":
        sql += f" ORDER BY {sev_rank} DESC, effective_priority_score DESC, id ASC"
    elif sort_by == "epss":
        sql += " ORDER BY COALESCE(epss_score, -1.0) DESC, effective_priority_score DESC, id ASC"
    else:
        sql += f" ORDER BY effective_priority_score DESC, is_kev DESC, {sev_rank} DESC, id ASC"

    rows = db.execute(text(sql), params).mappings().all()
    return [_hydrate_finding(db, r) for r in rows]


def supersede_scan_findings(db: Session, scan_id: str, *, actor_user_id: str | None = None) -> int:
    """Mark prior findings for a scan as superseded without SQL DELETE."""
    ids = list(
        db.execute(
            text("SELECT id FROM v_findings_current WHERE scan_id = :sid"),
            {"sid": scan_id},
        ).scalars().all()
    )
    now = utcnow()
    for fid in ids:
        seq = next_version(db, FindingWorkflowHistory.version_seq, FindingWorkflowHistory.finding_id, fid)
        db.add(
            FindingWorkflowHistory(
                finding_id=fid,
                version_seq=seq,
                status="superseded",
                reason="scan_rerun_superseded",
                actor_user_id=actor_user_id,
                recorded_at=now,
            )
        )
    if ids:
        db.flush()
    return len(ids)


def create_finding_occurrence(
    db: Session,
    *,
    scan_id: str,
    engine: str,
    rule_id: str | None = None,
    vuln_family: str = "other",
    cwe: str | None = None,
    owasp_category: str | None = None,
    cve_id: str | None = None,
    matched_engines: list[str] | None = None,
    engine_count: int = 1,
    confidence_level: str = "medium",
    epss_score: float | None = None,
    epss_percentile: float | None = None,
    is_kev: bool = False,
    kev_due_date: str | None = None,
    effective_priority_score: float = 0.0,
    sla_due_at: datetime | None = None,
    severity: str = "info",
    title: str,
    message: str | None = None,
    file_path: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
    snippet: str | None = None,
    risk_score: float = 0.0,
    status: str = "open",
    fingerprint: str | None = None,
    ai_verdict: str | None = None,
    ai_rationale: str | None = None,
    countermeasures: list[dict] | None = None,
    raw_payload: Any = None,
    remediation_pr_url: str | None = None,
    remediation_pr_number: int | None = None,
    remediation_branch: str | None = None,
    remediation_pr_state: str | None = None,
    actor_user_id: str | None = None,
    finding_id: str | None = None,
    commit: bool = False,
) -> FindingView:
    now = utcnow()
    rule = get_or_create_vuln_rule(
        db,
        engine=engine,
        rule_id=rule_id,
        vuln_family=vuln_family,
        cwe=cwe,
        owasp_category=owasp_category,
        default_title=title,
    )
    raw_blob = ensure_blob(db, raw_payload) if raw_payload is not None else None
    fid = finding_id or str(uuid4())
    eng_list = list(dict.fromkeys([str(e).strip() for e in (matched_engines or [engine]) if str(e).strip()]))
    occ = FindingOccurrence(
        id=fid,
        scan_id=scan_id,
        rule_catalog_id=rule.id,
        cve_id=cve_id,
        fingerprint=fingerprint,
        title=title[:512],
        message=message,
        severity=(severity or "info").lower()[:16],
        file_path=file_path[:1024] if file_path else None,
        line_start=line_start,
        line_end=line_end,
        snippet=snippet,
        risk_score=float(risk_score or 0.0),
        confidence_level=confidence_level[:32],
        engine_count=int(engine_count or len(eng_list) or 1),
        is_kev=bool(is_kev),
        kev_due_date=kev_due_date,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        effective_priority_score=float(effective_priority_score or 0.0),
        sla_due_at=sla_due_at,
        raw_payload_sha256=raw_blob.sha256_hash if raw_blob else None,
        created_at=now,
    )
    db.add(occ)
    db.flush()

    for eng_name in eng_list:
        db.add(FindingEngineDetection(finding_id=fid, engine_name=eng_name[:48]))

    db.add(
        FindingWorkflowHistory(
            finding_id=fid,
            version_seq=1,
            status=status,
            reason="finding_detected",
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )

    if ai_verdict or ai_rationale or countermeasures:
        append_finding_ai_triage(
            db,
            fid,
            ai_verdict=ai_verdict,
            ai_rationale=ai_rationale,
            countermeasures=countermeasures,
            commit=False,
        )

    if remediation_pr_url and remediation_pr_number is not None and remediation_branch:
        append_finding_remediation_pr(
            db,
            fid,
            pr_url=remediation_pr_url,
            pr_number=remediation_pr_number,
            branch_name=remediation_branch,
            pr_state=remediation_pr_state or "open",
            actor_user_id=actor_user_id,
            commit=False,
        )

    if commit:
        db.commit()
    return FindingView(
        id=fid,
        scan_id=scan_id,
        engine=rule.engine,
        rule_id=rule.rule_id,
        vuln_family=rule.vuln_family,
        cwe=rule.cwe,
        owasp_category=rule.owasp_category,
        cve_id=cve_id,
        matched_engines=eng_list,
        engine_count=occ.engine_count,
        confidence_level=occ.confidence_level,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        is_kev=occ.is_kev,
        kev_due_date=kev_due_date,
        effective_priority_score=occ.effective_priority_score,
        sla_due_at=sla_due_at,
        severity=occ.severity,
        title=occ.title,
        message=occ.message,
        file_path=occ.file_path,
        line_start=occ.line_start,
        line_end=occ.line_end,
        snippet=occ.snippet,
        risk_score=occ.risk_score,
        status=status,
        fingerprint=fingerprint,
        ai_verdict=ai_verdict,
        ai_rationale=ai_rationale,
        countermeasures=countermeasures,
        remediation_pr_url=remediation_pr_url,
        remediation_pr_number=remediation_pr_number,
        remediation_branch=remediation_branch,
        remediation_pr_state=remediation_pr_state,
        remediation_created_at=now if remediation_pr_url else None,
        created_at=now,
    )


def append_finding_workflow(
    db: Session,
    finding_id: str,
    *,
    status: str,
    actor_user_id: str | None = None,
    reason: str | None = None,
    commit: bool = True,
) -> FindingView | None:
    cur = get_finding(db, finding_id)
    if not cur:
        return None
    seq = next_version(db, FindingWorkflowHistory.version_seq, FindingWorkflowHistory.finding_id, finding_id)
    now = utcnow()
    db.add(
        FindingWorkflowHistory(
            finding_id=finding_id,
            version_seq=seq,
            status=status,
            reason=reason[:512] if reason else None,
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="finding",
        entity_id=finding_id,
        version_seq=seq,
        prev_status=cur.status,
        next_status=status,
        reason=reason or "finding_status_changed",
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_finding(db, finding_id)


def append_finding_ai_triage(
    db: Session,
    finding_id: str,
    *,
    ai_verdict: str | None = None,
    ai_rationale: str | None = None,
    countermeasures: list[dict] | None = None,
    commit: bool = True,
) -> None:
    seq = next_version(db, FindingAiTriage.version_seq, FindingAiTriage.finding_id, finding_id)
    cm_blob = ensure_blob(db, countermeasures) if countermeasures else None
    triage = FindingAiTriage(
        finding_id=finding_id,
        version_seq=seq,
        ai_verdict=ai_verdict[:32] if ai_verdict else None,
        ai_rationale=ai_rationale,
        countermeasures_blob_sha256=cm_blob.sha256_hash if cm_blob else None,
        recorded_at=utcnow(),
    )
    db.add(triage)
    db.flush()
    if countermeasures:
        for idx, item in enumerate(countermeasures):
            if not isinstance(item, dict):
                continue
            db.add(
                FindingCountermeasure(
                    triage_id=triage.id,
                    item_order=idx,
                    title=str(item.get("title") or "Remediation step")[:256],
                    steps_json=item.get("steps") or [],
                )
            )
    if commit:
        db.commit()


def append_finding_remediation_pr(
    db: Session,
    finding_id: str,
    *,
    pr_url: str,
    pr_number: int,
    branch_name: str,
    pr_state: str = "open",
    actor_user_id: str | None = None,
    commit: bool = True,
) -> FindingView | None:
    seq = next_version(db, FindingRemediationPr.version_seq, FindingRemediationPr.finding_id, finding_id)
    now = utcnow()
    db.add(
        FindingRemediationPr(
            finding_id=finding_id,
            version_seq=seq,
            pr_url=pr_url[:512],
            pr_number=int(pr_number),
            branch_name=branch_name[:128],
            pr_state=pr_state[:32],
            actor_user_id=actor_user_id,
            recorded_at=now,
        )
    )
    append_state_history(
        db,
        entity_type="finding_pr",
        entity_id=finding_id,
        version_seq=seq,
        prev_status=None,
        next_status=pr_state,
        changed_fields={"pr_number": pr_number, "pr_url": pr_url, "branch": branch_name},
        reason="remediation_pr_opened",
        actor_user_id=actor_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return get_finding(db, finding_id)


# ============================================================================
# Suppressions, SBOM & Threat Intel Versions (Append-Only)
# ============================================================================


def _row_to_supp(r: Any) -> SuppressionView:
    return SuppressionView(
        id=r["suppression_id"],
        project_id=r["project_id"],
        fingerprint=r["fingerprint"],
        reason=r["reason"],
        created_by_user_id=r["created_by_user_id"],
        status=r["status"],
        suppression_type=r["suppression_type"],
        justification=r["justification"],
        requested_by_user_id=r["requested_by_user_id"],
        reviewed_by_user_id=r["reviewed_by_user_id"],
        reviewed_at=ensure_utc(r["reviewed_at"]) if r["reviewed_at"] else None,
        expires_at=ensure_utc(r["expires_at"]) if r["expires_at"] else None,
        created_at=ensure_utc(r["recorded_at"]) or utcnow(),
    )


def get_suppression(db: Session, project_id: str, *, suppression_id: str | None = None, fingerprint: str | None = None) -> SuppressionView | None:
    if suppression_id:
        row = db.execute(
            text("SELECT * FROM v_suppressions_current WHERE project_id = :pid AND suppression_id = :sid"),
            {"pid": project_id, "sid": suppression_id},
        ).mappings().first()
    elif fingerprint:
        row = db.execute(
            text("SELECT * FROM v_suppressions_current WHERE project_id = :pid AND fingerprint = :fp"),
            {"pid": project_id, "fp": fingerprint},
        ).mappings().first()
    else:
        return None
    return _row_to_supp(row) if row else None


def list_suppressions(db: Session, project_id: str, *, status_filter: str | None = None) -> list[SuppressionView]:
    sql = "SELECT * FROM v_suppressions_current WHERE project_id = :pid"
    params: dict[str, Any] = {"pid": project_id}
    if status_filter:
        sql += " AND status = :st"
        params["st"] = status_filter
    sql += " ORDER BY recorded_at DESC"
    rows = db.execute(text(sql), params).mappings().all()
    return [_row_to_supp(r) for r in rows]


def upsert_suppression(
    db: Session,
    *,
    project_id: str,
    fingerprint: str,
    reason: str | None,
    created_by_user_id: str,
    status: str = "approved",
    suppression_type: str = "false_positive",
    justification: str | None = None,
    requested_by_user_id: str | None = None,
    reviewed_by_user_id: str | None = None,
    reviewed_at: datetime | None = None,
    expires_at: datetime | None = None,
    is_tombstone: bool = False,
    actor_user_id: str | None = None,
    suppression_id: str | None = None,
    commit: bool = True,
) -> SuppressionView | None:
    cur = get_suppression(
        db,
        project_id,
        suppression_id=suppression_id,
        fingerprint=None if suppression_id else fingerprint,
    )
    sid = (cur.id if cur else suppression_id) or str(uuid4())
    seq = next_version(db, SuppressionDecision.version_seq, SuppressionDecision.suppression_id, sid)
    now = utcnow()
    row = SuppressionDecision(
        suppression_id=sid,
        project_id=project_id,
        fingerprint=fingerprint[:64],
        version_seq=seq,
        status=status[:32],
        suppression_type=suppression_type[:32],
        reason=reason[:512] if reason else None,
        justification=justification,
        created_by_user_id=cur.created_by_user_id if cur else created_by_user_id,
        requested_by_user_id=(
            requested_by_user_id
            if requested_by_user_id is not None
            else (cur.requested_by_user_id if cur else created_by_user_id)
        ),
        reviewed_by_user_id=reviewed_by_user_id,
        reviewed_at=reviewed_at,
        expires_at=expires_at if expires_at is not None else (cur.expires_at if cur else None),
        is_tombstone=bool(is_tombstone),
        actor_user_id=actor_user_id or created_by_user_id,
        recorded_at=now,
    )
    db.add(row)
    append_state_history(
        db,
        entity_type="suppression",
        entity_id=sid,
        version_seq=seq,
        prev_status=cur.status if cur else None,
        next_status="tombstoned" if is_tombstone else status,
        changed_fields={"project_id": project_id, "fingerprint": fingerprint, "type": suppression_type},
        reason=reason or status,
        actor_user_id=actor_user_id or created_by_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    return None if is_tombstone else get_suppression(db, project_id, suppression_id=sid)


def create_sbom_version(
    db: Session,
    *,
    scan_id: str,
    project_id: str,
    spec_version: str = "CycloneDX-1.5",
    component_count: int = 0,
    license_summary: dict[str, int] | None = None,
    policy_violations_count: int = 0,
    sbom_data: dict[str, Any] | None = None,
    commit: bool = True,
) -> SbomView:
    seq = next_version(db, ScanSbomVersion.version_seq, ScanSbomVersion.scan_id, scan_id)
    now = utcnow()
    sbom_dict = sbom_data or {}
    blob = ensure_blob(db, sbom_dict)
    assert blob is not None
    ver = ScanSbomVersion(
        scan_id=scan_id,
        project_id=project_id,
        version_seq=seq,
        spec_version=spec_version[:32],
        component_count=int(component_count),
        policy_violations_count=int(policy_violations_count),
        sbom_blob_sha256=blob.sha256_hash,
        recorded_at=now,
    )
    db.add(ver)
    db.flush()
    lic = license_summary or {}
    for bucket, count in lic.items():
        if isinstance(count, dict):
            for sub_key, sub_count in count.items():
                key_name = f"{bucket}:{sub_key}"[:48]
                db.add(
                    ScanSbomLicenseCount(
                        sbom_version_id=ver.id,
                        license_bucket=key_name,
                        component_count=int(sub_count or 0),
                    )
                )
        else:
            db.add(
                ScanSbomLicenseCount(
                    sbom_version_id=ver.id,
                    license_bucket=str(bucket)[:48],
                    component_count=int(count or 0),
                )
            )
    if commit:
        db.commit()
    else:
        db.flush()
    return SbomView(
        id=ver.id,
        scan_id=scan_id,
        project_id=project_id,
        spec_version=ver.spec_version,
        component_count=ver.component_count,
        license_summary=dict(lic),
        policy_violations_count=ver.policy_violations_count,
        sbom=sbom_dict,
        created_at=now,
    )


def get_latest_sbom(db: Session, scan_id: str) -> SbomView | None:
    ver = db.scalar(
        select(ScanSbomVersion)
        .where(ScanSbomVersion.scan_id == scan_id)
        .order_by(ScanSbomVersion.version_seq.desc())
        .limit(1)
    )
    if not ver:
        return None
    lic_rows = list(
        db.scalars(select(ScanSbomLicenseCount).where(ScanSbomLicenseCount.sbom_version_id == ver.id)).all()
    )
    lic: dict[str, Any] = {}
    by_lic: dict[str, int] = {}
    for r in lic_rows:
        if ":" in r.license_bucket:
            prefix, sub = r.license_bucket.split(":", 1)
            if prefix == "by_license":
                by_lic[sub] = r.component_count
                continue
        lic[r.license_bucket] = r.component_count
    if by_lic:
        lic["by_license"] = by_lic
    sbom_dict = _load_blob_dict(db, ver.sbom_blob_sha256) or {}
    return SbomView(
        id=ver.id,
        scan_id=ver.scan_id,
        project_id=ver.project_id,
        spec_version=ver.spec_version,
        component_count=ver.component_count,
        license_summary=lic,
        policy_violations_count=ver.policy_violations_count,
        sbom=sbom_dict,
        created_at=ensure_utc(ver.recorded_at) or utcnow(),
    )


def upsert_cve_intel(
    db: Session,
    *,
    cve_id: str,
    is_kev: bool = False,
    kev_vendor: str | None = None,
    kev_product: str | None = None,
    kev_date_added: str | None = None,
    kev_due_date: str | None = None,
    kev_ransomware_use: str | None = None,
    epss_score: float | None = None,
    epss_percentile: float | None = None,
    existing: CveIntelView | None = None,
    next_seq: int | None = None,
    commit: bool = False,
) -> CveIntelView:
    clean = cve_id.strip().upper()[:64]
    cur = existing if existing is not None else get_cve_intel(db, clean)
    seq = next_seq if next_seq is not None else next_version(db, CveIntelVersion.version_seq, CveIntelVersion.cve_id, clean)
    now = utcnow()
    row = CveIntelVersion(
        cve_id=clean,
        version_seq=seq,
        is_kev=bool(is_kev or (cur.is_kev if cur else False)),
        kev_vendor=kev_vendor if kev_vendor is not None else (cur.kev_vendor if cur else None),
        kev_product=kev_product if kev_product is not None else (cur.kev_product if cur else None),
        kev_date_added=kev_date_added if kev_date_added is not None else (cur.kev_date_added if cur else None),
        kev_due_date=kev_due_date if kev_due_date is not None else (cur.kev_due_date if cur else None),
        kev_ransomware_use=(
            kev_ransomware_use if kev_ransomware_use is not None else (cur.kev_ransomware_use if cur else None)
        ),
        epss_score=epss_score if epss_score is not None else (cur.epss_score if cur else None),
        epss_percentile=epss_percentile if epss_percentile is not None else (cur.epss_percentile if cur else None),
        recorded_at=now,
    )
    db.add(row)
    if commit:
        db.commit()
    else:
        db.flush()
    return CveIntelView(
        cve_id=clean,
        is_kev=row.is_kev,
        kev_vendor=row.kev_vendor,
        kev_product=row.kev_product,
        kev_date_added=row.kev_date_added,
        kev_due_date=row.kev_due_date,
        kev_ransomware_use=row.kev_ransomware_use,
        epss_score=row.epss_score,
        epss_percentile=row.epss_percentile,
        updated_at=now,
    )


def get_cve_intel(db: Session, cve_id: str) -> CveIntelView | None:
    row = db.execute(
        text("SELECT * FROM v_cve_intel_current WHERE cve_id = :cid"),
        {"cid": cve_id.strip().upper()},
    ).mappings().first()
    if not row:
        return None
    return CveIntelView(
        cve_id=row["cve_id"],
        is_kev=bool(row["is_kev"]),
        kev_vendor=row["kev_vendor"],
        kev_product=row["kev_product"],
        kev_date_added=row["kev_date_added"],
        kev_due_date=row["kev_due_date"],
        kev_ransomware_use=row["kev_ransomware_use"],
        epss_score=row["epss_score"],
        epss_percentile=row["epss_percentile"],
        updated_at=ensure_utc(row["recorded_at"]) or utcnow(),
    )


def list_all_cve_intel(db: Session) -> dict[str, CveIntelView]:
    rows = db.execute(text("SELECT * FROM v_cve_intel_current")).mappings().all()
    out: dict[str, CveIntelView] = {}
    for row in rows:
        out[row["cve_id"]] = CveIntelView(
            cve_id=row["cve_id"],
            is_kev=bool(row["is_kev"]),
            kev_vendor=row["kev_vendor"],
            kev_product=row["kev_product"],
            kev_date_added=row["kev_date_added"],
            kev_due_date=row["kev_due_date"],
            kev_ransomware_use=row["kev_ransomware_use"],
            epss_score=row["epss_score"],
            epss_percentile=row["epss_percentile"],
            updated_at=ensure_utc(row["recorded_at"]) or utcnow(),
        )
    return out
