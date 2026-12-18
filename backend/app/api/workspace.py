from __future__ import annotations

import asyncio
import json
import logging
import queue
import threading
import time
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import PUBLIC_APP_URL
from app.core.database import db_session
from app.core.security import token_hash
from app.core.time import is_expired
from app.models import AuthSession
from app.schemas.workspace import (
    AutofixRunIn,
    FindingFixPrCreate,
    FindingStatusPatch,
    FindingStatusUpdate,
    FindingSuppressCreate,
    NotificationPrefsUpdate,
    ProjectAutofixPolicyUpdate,
    ProjectCreate,
    ProjectMemberIn,
    ProjectMemberRespondIn,
    ProjectMemberUpdate,
    ProjectUpdate,
    ScanCreate,
    SuppressionReviewIn,
)
from app.services import autofix_bot as autofix_svc
from app.services import github as github_svc
from app.services import notifications as notif_svc
from app.services import projects as project_svc
from app.services.audit import audit
from app.services.compliance import evaluate_scan_compliance, render_compliance_certificate_html
from app.services.store_autofix import (
    append_project_autofix_policy,
    get_project_autofix_policy,
    list_autofix_jobs,
    record_autofix_job,
)
from app.services.store_common import UserView
from app.services.store_identity import get_user_by_id
from app.services.store_scans import get_latest_sbom, get_scan as get_scan_v2, list_scan_findings, list_scans
from app.services.ws_hub import workspace_broadcaster

router = APIRouter(prefix="/workspace", tags=["workspace"])


@router.websocket("/ws")
async def workspace_ws(
    websocket: WebSocket,
    session: str | None = None,
    db: Session = Depends(db_session),
):
    """Real-time WebSocket stream for workspace scan progress & completion events."""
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
            if candidate and candidate.status == "active":
                user = candidate

    if not user:
        await websocket.close(code=1008)
        return

    await workspace_broadcaster.connect(websocket, user.id)
    try:
        await websocket.send_json({"type": "connected", "user_id": user.id})
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        logging.getLogger(__name__).debug("Workspace websocket disconnected cleanly")
    except Exception as exc:
        logging.getLogger(__name__).debug("Workspace websocket closed: %s", exc)
    finally:
        workspace_broadcaster.disconnect(websocket)



def _project_snapshot(project) -> dict:
    return {
        "project_id": project.id,
        "name": project.name,
        "github_repo_id": project.github_repo_id,
        "github_repo_full_name": project.github_repo_full_name,
    }


@router.get("/dashboard")
def dashboard(user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    return project_svc.workspace_dashboard(db, user)


@router.get("/projects")
def list_projects(user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    rows = project_svc.list_projects_with_roles(db, user)
    return {
        "items": [
            project_svc.public_project(p, my_role=role, my_invite_status=inv_status, db=db)
            for p, role, inv_status in rows
        ]
    }


@router.get("/project-invites")
def list_my_project_invites(user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    items = project_svc.list_pending_invites_for_user(db, user)
    return {"items": items, "total": len(items)}


@router.get("/projects/{project_id}/invite")
def get_my_project_invite(
    project_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    invite = project_svc.get_project_invite_detail(db, user, project_id)
    return {"invite": invite}


@router.get("/users/search")
def search_users_for_team(
    q: str = Query(default="", min_length=1, max_length=120),
    project_id: str | None = Query(default=None),
    limit: int = Query(default=8, ge=1, le=20),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    from app.core.rate_limit import rate_limiter

    rate_limiter.check(f"user_search:{user.id}", 60, 60)
    items = project_svc.search_workspace_users(db, user, query=q, project_id=project_id, limit=limit)
    return {"items": items, "total": len(items)}


@router.post("/projects", status_code=201)
def create_project(
    body: ProjectCreate,
    request: Request,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    try:
        project = project_svc.create_project(
            db,
            user,
            name=body.name,
            description=body.description,
            github_repo_id=body.github_repo_id,
            security_level=body.security_level,
            auto_scan_on_push=body.auto_scan_on_push,
            auto_scan_branch=body.auto_scan_branch,
            monitored_branches=body.monitored_branches,
            allow_developer_scans=body.allow_developer_scans,
        )
    except HTTPException as exc:
        if body.github_repo_id is not None and "owned by your connected GitHub" in str(exc.detail):
            audit(
                db,
                request,
                "github_repo_rejected",
                actor=user,
                target=user,
                after={"github_repo_id": body.github_repo_id, "reason": str(exc.detail)},
                status_code=exc.status_code,
            )
            db.commit()
        raise
    after = _project_snapshot(project)
    audit(db, request, "project_created", actor=user, target=user, after=after, status_code=201)
    if project.github_repo_id is not None:
        audit(db, request, "github_repo_attached", actor=user, target=user, after=after, status_code=201)
    db.commit()
    return {"project": project_svc.public_project(project, my_role="owner", my_invite_status="accepted", db=db)}


@router.get("/projects/{project_id}")
def get_project(project_id: str, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    project, role = project_svc.get_project_with_role(db, user, project_id)
    return {"project": project_svc.public_project(project, my_role=role, my_invite_status="accepted", db=db)}


@router.patch("/projects/{project_id}")
def patch_project(
    project_id: str,
    body: ProjectUpdate,
    request: Request,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    before_project = project_svc.get_owned_project(db, user, project_id)
    before = _project_snapshot(before_project)
    try:
        project = project_svc.update_project(
            db,
            user,
            project_id,
            name=body.name,
            description=body.description,
            github_repo_id=body.github_repo_id,
            clear_github=body.clear_github,
            security_level=body.security_level,
            base_url=body.base_url,
            criticality=body.criticality,
            notify_email_default=body.notify_email_default,
            notify_in_app_default=body.notify_in_app_default,
            auto_scan_on_push=body.auto_scan_on_push,
            auto_scan_branch=body.auto_scan_branch,
            monitored_branches=body.monitored_branches,
            scan_options=body.scan_options,
            sla_critical_days=body.sla_critical_days,
            sla_high_days=body.sla_high_days,
            sla_medium_days=body.sla_medium_days,
            sla_low_days=body.sla_low_days,
            require_suppression_approval=body.require_suppression_approval,
            allow_developer_scans=body.allow_developer_scans,
        )

    except HTTPException as exc:
        if body.github_repo_id is not None and "owned by your connected GitHub" in str(exc.detail):
            audit(
                db,
                request,
                "github_repo_rejected",
                actor=user,
                target=user,
                after={"project_id": project_id, "github_repo_id": body.github_repo_id, "reason": str(exc.detail)},
                status_code=exc.status_code,
            )
            db.commit()
        raise
    after = _project_snapshot(project)
    audit(db, request, "project_updated", actor=user, target=user, before=before, after=after, status_code=200)
    if body.github_repo_id is not None and project.github_repo_id is not None:
        audit(db, request, "github_repo_attached", actor=user, target=user, before=before, after=after, status_code=200)
    db.commit()
    role = project_svc.get_project_role(db, user, project) or "owner"
    return {"project": project_svc.public_project(project, my_role=role, my_invite_status="accepted", db=db)}


@router.delete("/projects/{project_id}", status_code=204)
def remove_project(
    project_id: str,
    request: Request,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project = project_svc.get_owned_project(db, user, project_id)
    before = _project_snapshot(project)
    project_svc.delete_project(db, user, project_id)
    audit(db, request, "project_deleted", actor=user, target=user, before=before, status_code=204)
    db.commit()
    return None


@router.get("/projects/{project_id}/scans")
def list_project_scans(
    project_id: str,
    branch: str | None = Query(default=None),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project_svc.get_owned_project(db, user, project_id)
    rows = project_svc.list_scans(db, user, project_id=project_id, branch=branch)
    return {"items": [project_svc.public_scan(scan, name) for scan, name in rows]}


@router.post("/projects/{project_id}/scans", status_code=201)
def create_project_scan(
    project_id: str,
    body: ScanCreate,
    request: Request,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project = project_svc.get_owned_project(db, user, project_id)
    if body.refs and len(body.refs) > 0:
        scans = project_svc.create_multi_branch_scans(
            db,
            user,
            project_id,
            refs=body.refs,
            target=body.target,
            security_level=body.security_level,
            scan_mode=body.scan_mode,
            scan_scope=body.scan_scope,
            notify_email=body.notify_email,
            notify_in_app=body.notify_in_app,
            engines=body.engines,
            path_excludes=body.path_excludes,
            fail_severity=body.fail_severity,
        )
        for s in scans:
            audit(
                db,
                request,
                "scan_started",
                actor=user,
                target=user,
                after={
                    "scan_id": s.id,
                    "project_id": project.id,
                    "project_name": project.name,
                    "target": s.target,
                    "ref": s.ref,
                    "source": s.source,
                    "status": s.status,
                },
                status_code=201,
            )
        db.commit()
        serialized = [project_svc.public_scan(s, project.name) for s in scans]
        return {"scan": serialized[0], "scans": serialized}

    scan = project_svc.create_scan(
        db,
        user,
        project_id,
        target=body.target,
        security_level=body.security_level,
        scan_mode=body.scan_mode,
        scan_scope=body.scan_scope,
        notify_email=body.notify_email,
        notify_in_app=body.notify_in_app,
        ref=body.ref,
        engines=body.engines,
        path_excludes=body.path_excludes,
        fail_severity=body.fail_severity,
    )
    audit(
        db,
        request,
        "scan_started",
        actor=user,
        target=user,
        after={
            "scan_id": scan.id,
            "project_id": project.id,
            "project_name": project.name,
            "target": scan.target,
            "ref": scan.ref,
            "source": scan.source,
            "status": scan.status,
            "scan_mode": scan.scan_mode,
            "security_level": scan.security_level,
            "eta_seconds": scan.eta_seconds,
        },
        status_code=201,
    )
    db.commit()
    return {"scan": project_svc.public_scan(scan, project.name)}


@router.get("/projects/{project_id}/scans/{scan_id}/findings")
@router.get("/scans/{scan_id}/findings")
def scan_findings(
    scan_id: str,
    is_kev: bool | None = Query(default=None),
    min_epss: float | None = Query(default=None, ge=0.0, le=1.0),
    min_engines: int | None = Query(default=None, ge=1),
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    sort_by: str = Query(default="priority", pattern="^(priority|severity|epss)$"),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
    project_id: str | None = None,
):
    scan = get_scan_v2(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    resolved_proj_id = project_id or scan.project_id
    project_svc.get_owned_project(db, user, resolved_proj_id)

    rows = list_scan_findings(
        db,
        scan_id,
        is_kev=is_kev,
        min_epss=min_epss,
        min_engines=min_engines,
        category=category,
        severity=severity,
        status_filter=status_filter,
        sort_by=sort_by,
    )
    serialized = [project_svc.public_finding(f) for f in rows]

    return {
        "scan_id": scan.id,
        "project_id": resolved_proj_id,
        "raw_findings_count": getattr(scan, "raw_findings_count", len(serialized)) or len(serialized),
        "correlated_findings_count": getattr(scan, "correlated_findings_count", len(serialized)) or len(serialized),
        "total": len(serialized),
        "findings": serialized,
        "items": serialized,
    }


@router.get("/projects/{project_id}/scans/{scan_id}/sbom")
def get_scan_sbom_summary(
    project_id: str,
    scan_id: str,
    db: Session = Depends(db_session),
    user: UserView = Depends(get_current_user),
):
    from app.services.engines.trivy_sbom import analyze_cyclonedx_sbom

    project = project_svc.get_owned_project(db, user, project_id)
    scan = get_scan_v2(db, scan_id)
    if not scan or scan.project_id != project.id:
        raise HTTPException(status_code=404, detail="Scan not found")

    artifact = get_latest_sbom(db, scan.id)
    if not artifact or artifact.project_id != project.id:
        raise HTTPException(
            status_code=404,
            detail="SBOM artifact not found for this scan",
        )

    sbom_dict = artifact.sbom if isinstance(artifact.sbom, dict) else {}
    analyzed = analyze_cyclonedx_sbom(sbom_dict)
    license_summary = artifact.license_summary or analyzed.license_summary

    return {
        "scan_id": scan.id,
        "project_id": project_id,
        "spec_version": artifact.spec_version,
        "component_count": artifact.component_count,
        "policy_violations_count": artifact.policy_violations_count,
        "license_summary": license_summary,
        "components": analyzed.components,
        "created_at": artifact.created_at.isoformat() if artifact.created_at else None,
    }


@router.get("/projects/{project_id}/scans/{scan_id}/sbom/download")
def download_scan_sbom_cyclonedx(
    project_id: str,
    scan_id: str,
    db: Session = Depends(db_session),
    user: UserView = Depends(get_current_user),
):
    project = project_svc.get_owned_project(db, user, project_id)
    scan = get_scan_v2(db, scan_id)
    if not scan or scan.project_id != project.id:
        raise HTTPException(status_code=404, detail="Scan not found")

    artifact = get_latest_sbom(db, scan.id)
    if not artifact or artifact.project_id != project.id:
        raise HTTPException(
            status_code=404,
            detail="SBOM artifact not found for this scan",
        )

    filename = f"veritas-sbom-scan-{scan.id}.cdx.json"
    return Response(
        content=json.dumps(artifact.sbom or {}, indent=2),
        media_type="application/vnd.cyclonedx+json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@router.patch("/findings/{finding_id}")
def patch_finding(
    finding_id: str,
    payload: FindingStatusPatch,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    finding = project_svc.update_finding_status(
        db,
        user,
        finding_id,
        status=payload.status,
        suppress=payload.suppress,
        reason=payload.reason,
        suppression_type=payload.suppression_type,
        justification=payload.justification,
        expires_in_days=payload.expires_in_days,
        request_approval=payload.request_approval,
    )
    return {"finding": project_svc.public_finding(finding)}



@router.post("/findings/{finding_id}/suppress")
def suppress_finding(
    finding_id: str,
    body: FindingSuppressCreate,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    finding = project_svc.suppress_finding(db, user, finding_id, reason=body.reason)
    return {"finding": project_svc.public_finding(finding)}


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    scan = project_svc.cancel_scan(db, user, scan_id)
    return {"scan": project_svc.public_scan(scan)}


@router.get("/projects/{project_id}/scans/compare")
def compare_scans(
    project_id: str,
    a: str = Query(...),
    b: str = Query(...),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    return project_svc.compare_scans(db, user, project_id, scan_a=a, scan_b=b)


@router.get("/projects/{project_id}/git-refs")
def project_git_refs(project_id: str, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    return project_svc.list_project_git_refs(db, user, project_id)


@router.get("/projects/{project_id}/branches")
def project_branches(project_id: str, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    return project_svc.list_project_branches(db, user, project_id)


@router.get("/scans")
def list_scans(
    branch: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    rows = project_svc.list_scans(db, user, branch=branch, limit=limit)
    return {"items": [project_svc.public_scan(scan, name) for scan, name in rows]}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    scan, project = project_svc.get_owned_scan(db, user, scan_id)
    return {"scan": project_svc.public_scan(scan, project.name)}


@router.post("/scans/{scan_id}/share")
def share_scan(scan_id: str, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    scan = project_svc.ensure_share_token(db, user, scan_id)
    return {
        "share_token": scan.share_token,
        "share_url": f"{PUBLIC_APP_URL}/report/{scan.share_token}",
        "scan": project_svc.public_scan(scan),
    }


@router.delete("/scans/{scan_id}/share")
def unshare_scan(scan_id: str, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    scan = project_svc.revoke_share_token(db, user, scan_id)
    return {"shared": False, "scan": project_svc.public_scan(scan)}


def _make_ai_event_forwarder(
    *,
    stream_id: str,
    scan_id: str,
    project_id: str,
    recipients: set[str],
    sse_queue: queue.Queue[tuple[str, dict] | None] | None = None,
):
    seq = 0
    seq_lock = threading.Lock()

    def _next_seq() -> int:
        nonlocal seq
        with seq_lock:
            seq += 1
            return seq

    def on_event(ev: dict) -> None:
        kind = ev.get("event")
        if kind not in {"status", "delta"}:
            return
        cur_seq = _next_seq()
        body = {k: v for k, v in ev.items() if k != "event"}
        body["stream_id"] = stream_id
        body["seq"] = cur_seq
        ws_type = "ai_summary_status" if kind == "status" else "ai_summary_delta"
        workspace_broadcaster.broadcast_ai_event_to_users(
            recipients,
            event_type=ws_type,
            project_id=project_id,
            scan_id=scan_id,
            data=body,
        )
        if sse_queue is not None:
            sse_queue.put((kind, body))

    return on_event, _next_seq


def _finalize_ai_summary_http(
    db: Session,
    *,
    request: Request | None,
    user: UserView | None,
    scan,
    project_id: str,
    project_name: str,
    meta: dict,
    stream_id: str,
    seq: int,
    recipients: set[str],
) -> dict:
    status = meta.get("status")
    audit(
        db,
        request,
        "scan_ai_summary_generated",
        actor=user,
        target=user,
        after={
            "scan_id": scan.id,
            "project_id": project_id,
            "ai_status": status,
        },
        status_code=200,
    )
    db.commit()
    scan_payload = project_svc.public_scan(scan, project_name)
    done_body = {
        "stream_id": stream_id,
        "seq": seq,
        "ai_status": status,
        "ai_report": meta.get("report_markdown"),
        "findings_in_report": meta.get("findings_in_report"),
        "scan": scan_payload,
    }
    workspace_broadcaster.broadcast_ai_event_to_users(
        recipients,
        event_type="ai_summary_done",
        project_id=project_id,
        scan_id=scan.id,
        data=done_body,
    )
    return done_body


@router.post("/projects/{project_id}/scans/{scan_id}/ai-summary")
@router.post("/scans/{scan_id}/ai-summary")
def generate_scan_ai_summary_endpoint(
    scan_id: str,
    request: Request,
    stream: bool = Query(default=False),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
    project_id: str | None = None,
):
    from app.core import database as core_db
    from app.services.ai_report import _provider, generate_scan_ai_summary

    scan, project = project_svc.get_owned_scan(db, user, scan_id, require_write=True)
    if project_id and scan.project_id != project_id:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status in {"queued", "running"}:
        raise HTTPException(
            status_code=409,
            detail="Wait for the scan to finish before generating an AI summary.",
        )
    if scan.status == "cancelled":
        raise HTTPException(status_code=409, detail="Cancelled scans cannot generate an AI summary.")
    if not _provider():
        raise HTTPException(
            status_code=503,
            detail="AI Executive Summary is unavailable because no AI provider API key is configured on the server.",
        )

    accept_hdr = (request.headers.get("accept") or "").lower()
    want_stream = stream or ("text/event-stream" in accept_hdr)
    _, recipients = workspace_broadcaster.resolve_scan_recipients(db, scan)
    stream_id = str(uuid4())

    if want_stream:
        event_q: queue.Queue[tuple[str, dict] | None] = queue.Queue()
        forward_event, next_seq = _make_ai_event_forwarder(
            stream_id=stream_id,
            scan_id=scan.id,
            project_id=project.id,
            recipients=recipients,
            sse_queue=event_q,
        )
        target_scan_id = scan.id
        target_project_id = project.id
        target_project_name = project.name
        actor_id = user.id
        try:
            request.state.audit_logged = True
        except Exception as exc:
            logging.getLogger(__name__).debug("Failed setting audit_logged state: %s", exc)

        def _worker() -> None:
            try:
                with core_db.SessionLocal() as worker_db:
                    meta = generate_scan_ai_summary(worker_db, target_scan_id, on_event=forward_event)
                    ai_status = meta.get("status")
                    if ai_status == "skipped_no_key":
                        detail = "AI Executive Summary is unavailable because no AI provider API key is configured on the server."
                        event_q.put(("error", {"stream_id": stream_id, "seq": next_seq(), "detail": detail}))
                        return
                    if ai_status not in {"ok", "ok_empty"}:
                        detail = "AI Executive Summary generation could not be completed right now. Please try again."
                        event_q.put(("error", {"stream_id": stream_id, "seq": next_seq(), "detail": detail}))
                        return

                    worker_scan = get_scan_v2(worker_db, target_scan_id)
                    worker_actor = get_user_by_id(worker_db, actor_id)
                    if not worker_scan:
                        event_q.put(("error", {"stream_id": stream_id, "seq": next_seq(), "detail": "Scan not found."}))
                        return
                    done_body = _finalize_ai_summary_http(
                        worker_db,
                        request=None,
                        user=worker_actor,
                        scan=worker_scan,
                        project_id=target_project_id,
                        project_name=target_project_name,
                        meta=meta,
                        stream_id=stream_id,
                        seq=next_seq(),
                        recipients=recipients,
                    )
                    workspace_broadcaster.broadcast_scan(worker_db, worker_scan)
                    event_q.put(("done", done_body))
            except Exception:
                event_q.put(
                    (
                        "error",
                        {
                            "stream_id": stream_id,
                            "seq": next_seq(),
                            "detail": "AI Executive Summary generation could not be completed right now. Please try again.",
                        },
                    )
                )
            finally:
                event_q.put(None)

        threading.Thread(target=_worker, name=f"veritas-ai-{target_scan_id[:8]}", daemon=True).start()

        async def _sse_stream():
            last_keepalive = time.monotonic()
            while True:
                try:
                    item = event_q.get_nowait()
                except queue.Empty:
                    now = time.monotonic()
                    if (now - last_keepalive) >= 4.0:
                        last_keepalive = now
                        yield ": keepalive\n\n"
                    await asyncio.sleep(0.02)
                    continue
                if item is None:
                    break
                ev_name, ev_data = item
                last_keepalive = time.monotonic()
                yield f"event: {ev_name}\ndata: {json.dumps(ev_data, default=str)}\n\n"

        return StreamingResponse(
            _sse_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    forward_event, next_seq = _make_ai_event_forwarder(
        stream_id=stream_id,
        scan_id=scan.id,
        project_id=project.id,
        recipients=recipients,
        sse_queue=None,
    )
    meta = generate_scan_ai_summary(db, scan.id, on_event=forward_event)
    status = meta.get("status")
    if status == "skipped_no_key":
        raise HTTPException(
            status_code=503,
            detail="AI Executive Summary is unavailable because no AI provider API key is configured on the server.",
        )
    if status not in {"ok", "ok_empty"}:
        raise HTTPException(
            status_code=502,
            detail="AI Executive Summary generation could not be completed right now. Please try again.",
        )

    scan = get_scan_v2(db, scan.id) or scan
    done_body = _finalize_ai_summary_http(
        db,
        request=request,
        user=user,
        scan=scan,
        project_id=project.id,
        project_name=project.name,
        meta=meta,
        stream_id=stream_id,
        seq=next_seq(),
        recipients=recipients,
    )
    return {
        "scan": done_body["scan"],
        "ai_status": done_body["ai_status"],
        "ai_report": done_body["ai_report"],
    }


@router.get("/github/status")
def github_status(user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    return github_svc.connection_status(db, user)


@router.get("/github/authorize")
def github_authorize(user: UserView = Depends(get_current_user)):
    url = github_svc.begin_oauth(user)
    return RedirectResponse(url=url, status_code=302)


@router.get("/github/callback")
def github_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    db: Session = Depends(db_session),
):
    if not code or not state:
        return RedirectResponse(url=f"{PUBLIC_APP_URL}/user/projects/new?error=missing_code", status_code=302)
    try:
        conn = github_svc.complete_oauth(db, code=code, state=state)
        user = get_user_by_id(db, conn.user_id)
        if user:
            audit(
                db,
                request,
                "github_connected",
                actor=user,
                target=user,
                after={"github_login": conn.github_login, "github_user_id": conn.github_user_id},
                status_code=302,
            )
            db.commit()
    except HTTPException as exc:
        detail = str(exc.detail).replace(" ", "_")[:80]
        # Best-effort failure audit without a resolved user (state may be invalid).
        audit(db, request, "github_oauth_failed", after={"reason": str(exc.detail)[:200]}, status_code=302)
        db.commit()
        return RedirectResponse(url=f"{PUBLIC_APP_URL}/user/projects/new?error={detail}", status_code=302)
    except Exception:
        audit(db, request, "github_oauth_failed", after={"reason": "oauth_failed"}, status_code=302)
        db.commit()
        return RedirectResponse(url=f"{PUBLIC_APP_URL}/user/projects/new?error=oauth_failed", status_code=302)
    return RedirectResponse(url=f"{PUBLIC_APP_URL}/user/projects/new?connected=1", status_code=302)


@router.post("/github/disconnect")
def github_disconnect(
    request: Request,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    status = github_svc.connection_status(db, user)
    github_svc.disconnect(db, user)
    audit(
        db,
        request,
        "github_disconnected",
        actor=user,
        target=user,
        before={"github_login": status.get("github_login"), "connected": status.get("connected")},
        status_code=200,
    )
    db.commit()
    return {"ok": True}


@router.get("/github/repos")
def github_repos(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=30, ge=1, le=100),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    return {"items": github_svc.list_owned_repos(db, user, page=page, per_page=per_page)}


@router.get("/github/repos/{repo_id}/refs")
def github_repo_refs(repo_id: int, user: UserView = Depends(get_current_user), db: Session = Depends(db_session)):
    """Branches/tags for an owned repo (used by New project Advanced before create)."""
    meta = github_svc.verify_owned_repo(db, user, repo_id)
    refs = github_svc.list_repo_refs(db, user, meta["full_name"])
    refs["default"] = meta.get("default_branch")
    return refs


# ============================================================================
# Phase 6B: Project Member RBAC Endpoints
# ============================================================================


@router.get("/projects/{project_id}/members")
def list_members(
    project_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    items = project_svc.list_project_members(db, user, project_id)
    return {"items": items, "members": items, "total": len(items)}


@router.post("/projects/{project_id}/members")
def add_member(
    project_id: str,
    payload: ProjectMemberIn,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    member = project_svc.add_or_update_project_member(
        db,
        user,
        project_id,
        email=payload.email,
        username=payload.username,
        user_id=payload.user_id,
        role=payload.role,
        require_acceptance=payload.require_acceptance,
    )
    return {"member": member}


@router.patch("/projects/{project_id}/members/{member_user_id}")
def update_member_role(
    project_id: str,
    member_user_id: str,
    payload: ProjectMemberUpdate,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    member = project_svc.update_project_member_role(
        db,
        user,
        project_id,
        member_user_id,
        role=payload.role,
        resend_invite=payload.resend_invite,
    )
    return {"member": member}


@router.post("/projects/{project_id}/members/respond")
def respond_to_member_invite(
    project_id: str,
    payload: ProjectMemberRespondIn,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    member = project_svc.respond_to_project_invite(
        db,
        user,
        project_id,
        decision=payload.decision,
    )
    return {"member": member}


@router.delete("/projects/{project_id}/members/{member_user_id}")
def remove_member(
    project_id: str,
    member_user_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project_svc.remove_project_member(db, user, project_id, member_user_id)
    return {"removed": True, "user_id": member_user_id}


# ============================================================================
# Phase 6B: Suppression Governance Endpoints
# ============================================================================


@router.get("/projects/{project_id}/suppressions")
def get_project_suppressions(
    project_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    items = project_svc.list_project_suppressions(db, user, project_id)
    return {"items": items, "suppressions": items, "total": len(items)}


@router.post("/projects/{project_id}/suppressions/{suppression_id}/review")
def review_suppression(
    project_id: str,
    suppression_id: str,
    payload: SuppressionReviewIn,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    reviewed = project_svc.review_finding_suppression(
        db,
        user,
        project_id,
        suppression_id,
        decision=payload.decision,
        review_note=payload.review_note,
        expires_in_days=payload.expires_in_days,
    )
    return {"suppression": reviewed}


# ============================================================================
# Phase 6B: Compliance Posture & Certificate Export Endpoints
# ============================================================================


@router.get("/projects/{project_id}/scans/{scan_id}/compliance")
def get_scan_compliance_posture(
    project_id: str,
    scan_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project = project_svc.get_owned_project(db, user, project_id)
    scan, scan_proj = project_svc.get_owned_scan(db, user, scan_id)
    if scan_proj.id != project.id:
        raise HTTPException(status_code=404, detail="Scan not found in this project.")
    project_svc.expire_stale_suppressions(db, project.id)
    return evaluate_scan_compliance(db, project, scan)


@router.get("/projects/{project_id}/scans/{scan_id}/compliance/export")
def export_scan_compliance_certificate(
    project_id: str,
    scan_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project = project_svc.get_owned_project(db, user, project_id)
    scan, scan_proj = project_svc.get_owned_scan(db, user, scan_id)
    if scan_proj.id != project.id:
        raise HTTPException(status_code=404, detail="Scan not found in this project.")
    project_svc.expire_stale_suppressions(db, project.id)
    compliance_data = evaluate_scan_compliance(db, project, scan)
    html_doc = render_compliance_certificate_html(compliance_data)
    filename = f"veritas-compliance-certificate-{scan.id}.html"
    return HTMLResponse(
        content=html_doc,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


from app.services.remediation import create_finding_fix_pr, generate_finding_fix_plan


@router.post("/findings/{finding_id}/fix-plan")
def create_finding_fix_plan(
    finding_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    return generate_finding_fix_plan(db, user, finding_id)


@router.post("/findings/{finding_id}/fix-pr")
def open_finding_fix_pr(
    finding_id: str,
    request: Request,
    payload: FindingFixPrCreate | None = None,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    body = payload or FindingFixPrCreate()
    res = create_finding_fix_pr(
        db,
        user,
        finding_id,
        unified_diff=body.unified_diff,
        branch_name=body.branch_name,
        commit_message=body.commit_message,
        pr_title=body.pr_title,
        pr_body=body.pr_body,
        base_branch=body.base_branch,
    )
    record_autofix_job(
        db,
        project_id=res["project_id"],
        scan_id=res["scan_id"],
        trigger_source="manual_single",
        mode=str(res.get("patch_mode") or "single_finding"),
        target_file=res.get("target_file"),
        finding_ids=[finding_id],
        triggered_by_user_id=user.id,
        status="reused" if res.get("reused_existing") else "opened",
        pr_url=res.get("pr_url"),
        pr_number=res.get("pr_number"),
        branch_name=res.get("branch_name"),
        base_branch=res.get("base_branch"),
        actor_mode=str(res.get("actor_mode") or "oauth_bot_identity"),
        patch_count=1,
        summary_text=str(res.get("pr_title") or "VERITAS AutoFix PR"),
        commit=False,
    )
    audit(
        db,
        request,
        "finding_remediation_pr_created",
        actor=user,
        target=user,
        after={
            "finding_id": finding_id,
            "pr_number": res["pr_number"],
            "pr_url": res["pr_url"],
            "branch": res["branch_name"],
            "target_file": res["target_file"],
            "patch_mode": res["patch_mode"],
        },
        status_code=200,
    )
    db.commit()
    return res


# ============================================================================
# VERITAS AutoFix Bot (`veritas-autofix[bot]`)
# ============================================================================


@router.get("/autofix/status")
def get_autofix_status(
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    rows = project_svc.list_projects_with_roles(db, user)
    project_ids = [p.id for p, _, _ in rows]
    name_map = {p.id: p.name for p, _, _ in rows}
    status = autofix_svc.autofix_bot_status(db, project_ids=project_ids)
    policies = []
    for p, role, _ in rows:
        pol = autofix_svc.public_autofix_policy(get_project_autofix_policy(db, p.id))
        pol["project_name"] = p.name
        pol["github_repo_full_name"] = p.github_repo_full_name
        pol["github_default_branch"] = p.github_default_branch
        pol["my_role"] = role
        policies.append(pol)
    jobs = [
        autofix_svc.public_autofix_job(j, project_name=name_map.get(j.project_id))
        for j in list_autofix_jobs(db, project_ids=project_ids, limit=100)
    ]
    return {
        "bot": status,
        "policies": policies,
        "jobs": jobs,
    }


@router.get("/autofix/jobs")
def list_workspace_autofix_jobs(
    project_id: str | None = Query(default=None),
    limit: int = Query(default=80, ge=1, le=200),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    rows = project_svc.list_projects_with_roles(db, user)
    allowed_ids = [p.id for p, _, _ in rows]
    name_map = {p.id: p.name for p, _, _ in rows}
    if project_id and project_id not in allowed_ids:
        raise HTTPException(status_code=404, detail="Project not found.")
    jobs = list_autofix_jobs(
        db,
        project_ids=None if project_id else allowed_ids,
        project_id=project_id,
        limit=limit,
    )
    return {
        "items": [autofix_svc.public_autofix_job(j, project_name=name_map.get(j.project_id)) for j in jobs],
        "total": len(jobs),
    }


@router.get("/projects/{project_id}/autofix")
def get_project_autofix(
    project_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project, role = project_svc.get_project_with_role(db, user, project_id)
    pol = autofix_svc.public_autofix_policy(get_project_autofix_policy(db, project.id))
    pol["my_role"] = role
    jobs = [
        autofix_svc.public_autofix_job(j, project_name=project.name)
        for j in list_autofix_jobs(db, project_id=project.id, limit=50)
    ]
    return {
        "policy": pol,
        "jobs": jobs,
        "bot": github_svc.github_app_status(),
    }


@router.patch("/projects/{project_id}/autofix")
def update_project_autofix(
    project_id: str,
    payload: ProjectAutofixPolicyUpdate,
    request: Request,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project = project_svc.get_owned_project(
        db,
        user,
        project_id,
        allowed_roles={"owner"},
        require_write=True,
    )
    before = autofix_svc.public_autofix_policy(get_project_autofix_policy(db, project.id))
    updated = append_project_autofix_policy(
        db,
        project.id,
        actor_user_id=user.id,
        **payload.model_dump(exclude_unset=True),
    )
    after = autofix_svc.public_autofix_policy(updated)
    audit(
        db,
        request,
        "project_autofix_policy_updated",
        actor=user,
        target=user,
        before=before,
        after=after,
        status_code=200,
    )
    db.commit()
    return {"policy": after}


@router.post("/projects/{project_id}/autofix/run")
def trigger_project_autofix(
    project_id: str,
    request: Request,
    payload: AutofixRunIn | None = None,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    project, _ = project_svc.get_project_with_role(
        db,
        user,
        project_id,
        allowed_roles={"owner", "security_lead"},
        require_write=True,
    )
    body = payload or AutofixRunIn()
    scan = None
    if body.scan_id:
        scan = get_scan_v2(db, body.scan_id)
        if not scan or scan.project_id != project.id:
            raise HTTPException(status_code=404, detail="Scan not found in this project.")
    else:
        recent = [
            s
            for s in list_scans(db, project_id=project.id, limit=20)
            if s.status == "completed"
            or (s.status == "failed" and (s.error_message or "").startswith("Severity policy failed"))
        ]
        if not recent:
            raise HTTPException(
                status_code=400,
                detail="No completed scans exist yet for this project. Run a scan first.",
            )
        scan = recent[0]

    res = autofix_svc.run_autofix_for_scan(
        db,
        user,
        scan,
        project,
        trigger_source="manual_batch",
        min_severity=body.min_severity,
        max_prs=body.max_prs,
    )
    audit(
        db,
        request,
        "project_autofix_run",
        actor=user,
        target=user,
        after={
            "project_id": project.id,
            "scan_id": scan.id,
            "prs_opened": res["prs_opened"],
            "prs_reused": res["prs_reused"],
            "patched_findings_count": res["patched_findings_count"],
        },
        status_code=200,
    )
    db.commit()
    return res


# ============================================================================
# Notification Center & Preferences
# ============================================================================


@router.get("/notifications")
def list_notifications(
    category: str | None = Query(default=None),
    unread_only: bool = Query(default=False),
    limit: int = Query(default=80, ge=1, le=200),
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    return notif_svc.list_user_notifications(
        db,
        user,
        category=category,
        unread_only=unread_only,
        limit=limit,
    )


@router.patch("/notifications/{notification_id}/read")
def read_notification(
    notification_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    item = notif_svc.mark_notification_read(db, user, notification_id)
    if not item:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return {"notification": item}


@router.post("/notifications/read-all")
def read_all_notifications(
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    updated = notif_svc.mark_all_notifications_read(db, user)
    return {"updated": updated}


@router.delete("/notifications/{notification_id}")
def delete_notification(
    notification_id: str,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    ok = notif_svc.archive_notification(db, user, notification_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return {"archived": True}


@router.get("/notification-preferences")
def get_notification_preferences(user: UserView = Depends(get_current_user)):
    return {"preferences": notif_svc.get_user_notification_prefs(user)}


@router.put("/notification-preferences")
def put_notification_preferences(
    payload: NotificationPrefsUpdate,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    prefs = notif_svc.update_user_notification_prefs(
        db,
        user,
        payload.model_dump(exclude_unset=True),
    )
    return {"preferences": prefs}


