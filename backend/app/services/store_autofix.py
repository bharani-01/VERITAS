"""Append-only VERITAS AutoFix Bot policy and job lifecycle repository."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.time import ensure_utc, utcnow
from app.models.workspace_v2 import (
    AutofixJob,
    AutofixJobEvent,
    RawPayloadBlob,
)
from app.services.state_history import append_state_history
from app.services.store_common import (
    AutofixJobView,
    ensure_blob,
    next_version,
)


def _load_finding_ids(db: Session, sha: str | None) -> list[str]:
    if not sha:
        return []
    blob = db.get(RawPayloadBlob, sha)
    if blob and isinstance(blob.payload_json, list):
        return [str(x) for x in blob.payload_json if x]
    return []


def _row_to_job_view(db: Session, row: Any) -> AutofixJobView:
    return AutofixJobView(
        id=row["id"],
        project_id=row["project_id"],
        scan_id=row["scan_id"],
        trigger_source=row["trigger_source"],
        mode=row["mode"],
        target_file=row["target_file"],
        finding_ids=_load_finding_ids(db, row["finding_ids_blob_sha256"]),
        triggered_by_user_id=row["triggered_by_user_id"],
        status=row["status"] or "skipped",
        pr_url=row["pr_url"],
        pr_number=row["pr_number"],
        branch_name=row["branch_name"],
        base_branch=row["base_branch"],
        actor_mode=row["actor_mode"] or "oauth_bot_identity",
        patch_count=int(row["patch_count"] or 0),
        error_message=row["error_message"],
        summary_text=row["summary_text"],
        version_seq=int(row["version_seq"] or 1),
        created_at=ensure_utc(row["created_at"]) or utcnow(),
        updated_at=ensure_utc(row["updated_at"]) or utcnow(),
    )


def get_autofix_job(db: Session, job_id: str) -> AutofixJobView | None:
    row = db.execute(
        text("SELECT * FROM v_autofix_jobs_current WHERE id = :jid"),
        {"jid": job_id},
    ).mappings().first()
    return _row_to_job_view(db, row) if row else None


def record_autofix_job(
    db: Session,
    *,
    project_id: str,
    scan_id: str | None,
    trigger_source: str,
    mode: str,
    target_file: str | None,
    finding_ids: list[str],
    triggered_by_user_id: str | None,
    status: str,
    pr_url: str | None = None,
    pr_number: int | None = None,
    branch_name: str | None = None,
    base_branch: str | None = None,
    actor_mode: str = "oauth_bot_identity",
    patch_count: int = 0,
    error_message: str | None = None,
    summary_text: str | None = None,
    commit: bool = True,
) -> AutofixJobView:
    now = utcnow()
    jid = str(uuid4())
    blob = ensure_blob(db, finding_ids) if finding_ids else None
    job = AutofixJob(
        id=jid,
        project_id=project_id,
        scan_id=scan_id,
        trigger_source=trigger_source[:32],
        mode=mode[:32],
        target_file=target_file[:512] if target_file else None,
        finding_ids_blob_sha256=blob.sha256_hash if blob else None,
        triggered_by_user_id=triggered_by_user_id,
        created_at=now,
    )
    db.add(job)
    db.flush()

    ev = AutofixJobEvent(
        job_id=jid,
        version_seq=1,
        status=status[:24],
        pr_url=pr_url[:512] if pr_url else None,
        pr_number=int(pr_number) if pr_number is not None else None,
        branch_name=branch_name[:128] if branch_name else None,
        base_branch=base_branch[:128] if base_branch else None,
        actor_mode=actor_mode[:32],
        patch_count=int(patch_count),
        error_message=error_message[:1000] if error_message else None,
        summary_text=summary_text,
        recorded_at=now,
    )
    db.add(ev)
    append_state_history(
        db,
        entity_type="autofix_job",
        entity_id=jid,
        version_seq=1,
        prev_status=None,
        next_status=status[:24],
        changed_fields={
            "project_id": project_id,
            "scan_id": scan_id,
            "pr_number": pr_number,
            "patch_count": patch_count,
            "actor_mode": actor_mode,
        },
        reason=f"autofix_{trigger_source}",
        actor_user_id=triggered_by_user_id,
        valid_from=now,
    )
    if commit:
        db.commit()
    else:
        db.flush()
    created = get_autofix_job(db, jid)
    assert created is not None
    return created


def append_autofix_pr_state_by_number(
    db: Session,
    project_id: str,
    pr_number: int,
    *,
    next_status: str,
    actor_user_id: str | None = None,
    commit: bool = True,
) -> int:
    """Append PR merged/closed transition to matching AutofixJobs & FindingRemediationPr rows."""
    rows = db.execute(
        text(
            "SELECT * FROM v_autofix_jobs_current "
            "WHERE project_id = :pid AND pr_number = :prn"
        ),
        {"pid": project_id, "prn": int(pr_number)},
    ).mappings().all()
    now = utcnow()
    updated = 0
    for r in rows:
        if r["status"] == next_status:
            continue
        seq = next_version(db, AutofixJobEvent.version_seq, AutofixJobEvent.job_id, r["id"])
        db.add(
            AutofixJobEvent(
                job_id=r["id"],
                version_seq=seq,
                status=next_status[:24],
                pr_url=r["pr_url"],
                pr_number=r["pr_number"],
                branch_name=r["branch_name"],
                base_branch=r["base_branch"],
                actor_mode=r["actor_mode"] or "oauth_bot_identity",
                patch_count=int(r["patch_count"] or 0),
                error_message=None,
                summary_text=r["summary_text"],
                recorded_at=now,
            )
        )
        append_state_history(
            db,
            entity_type="autofix_job",
            entity_id=r["id"],
            version_seq=seq,
            prev_status=r["status"],
            next_status=next_status[:24],
            changed_fields={"pr_number": pr_number, "project_id": project_id},
            reason="github_pr_webhook",
            actor_user_id=actor_user_id,
            valid_from=now,
        )
        updated += 1

    # Sync FindingRemediationPr status cleanly (append-only!) for any finding linked to this PR
    from app.models.workspace_v2 import FindingRemediationPr
    from app.services.store_scans import append_finding_remediation_pr

    frows = db.execute(
        text(
            "SELECT f.id AS finding_id, f.remediation_pr_url, f.remediation_pr_number, "
            "f.remediation_branch, f.remediation_pr_state "
            "FROM v_findings_current f "
            "JOIN scans_hub s ON s.id = f.scan_id "
            "WHERE s.project_id = :pid AND f.remediation_pr_number = :prn"
        ),
        {"pid": project_id, "prn": int(pr_number)},
    ).mappings().all()
    _ = FindingRemediationPr
    for fr in frows:
        if fr["remediation_pr_state"] == next_status or not fr["remediation_pr_url"] or not fr["remediation_branch"]:
            continue
        append_finding_remediation_pr(
            db,
            fr["finding_id"],
            pr_url=fr["remediation_pr_url"],
            pr_number=int(fr["remediation_pr_number"]),
            branch_name=fr["remediation_branch"],
            pr_state=next_status[:32],
            actor_user_id=actor_user_id,
            commit=False,
        )
        updated += 1

    if commit:
        db.commit()
    else:
        db.flush()
    return updated
