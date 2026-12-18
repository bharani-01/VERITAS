from __future__ import annotations

import hashlib
import hmac
import json

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.crypto import decrypt_secret
from app.core.database import db_session
from app.core.logging import log_action
from app.services import projects as project_svc
from app.services.store_autofix import append_autofix_pr_state_by_number
from app.services.store_common import ProjectView
from app.services.store_projects import find_projects_for_webhook_repo

router = APIRouter(prefix="/webhooks", tags=["webhooks"])
_HANDLED_EVENTS = {"push", "pull_request"}


def _verify_signature(*, secret: str, body: bytes, signature_header: str | None) -> bool:
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    return hmac.compare_digest(expected, signature_header)


@router.post("/github")
async def github_webhook(
    request: Request,
    db: Session = Depends(db_session),
    x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    x_github_event: str | None = Header(default=None, alias="X-GitHub-Event"),
    x_github_delivery: str | None = Header(default=None, alias="X-GitHub-Delivery"),
):
    """GitHub webhook handler (`push`, `pull_request`) with per-project HMAC verification."""
    body = await request.body()
    if x_github_event == "ping":
        log_action("WEBHOOK", "github_ping", status=200, extra={"delivery": x_github_delivery})
        return {"ok": True, "pong": True}
    ev_name = (x_github_event or "push").strip().lower()
    if x_github_event and ev_name not in _HANDLED_EVENTS:
        log_action(
            "WEBHOOK",
            "github_ignored_event",
            status=200,
            extra={"event": x_github_event, "delivery": x_github_delivery},
        )
        return {"ok": True, "skipped": "event", "event": x_github_event}

    try:
        payload = json.loads(body.decode("utf-8") or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.") from exc

    repo = payload.get("repository") or {}
    repo_id = repo.get("id")
    if repo_id is None:
        return {"ok": True, "skipped": "no_repo"}

    # Match candidate projects that have this repo + webhook secret; verify signature against each secret.
    candidates = find_projects_for_webhook_repo(
        db,
        int(repo_id),
        include_inactive_push=(ev_name in {"pull_request", "issue_comment"}),
    )
    if not candidates:
        return {"ok": True, "skipped": "no_project"}

    matched: ProjectView | None = None
    for project in candidates:
        enc = getattr(project, "github_webhook_secret", None)
        if not enc:
            continue
        try:
            secret = decrypt_secret(enc)
        except ValueError:
            continue
        if _verify_signature(secret=secret, body=body, signature_header=x_hub_signature_256):
            matched = project
            break

    if not matched:
        log_action(
            "WEBHOOK",
            "github_invalid_signature",
            status=401,
            extra={"repo_id": repo_id, "event": ev_name, "delivery": x_github_delivery},
        )
        raise HTTPException(status_code=401, detail="Invalid webhook signature.")

    if ev_name == "pull_request":
        action = (payload.get("action") or "").strip().lower()
        pr = payload.get("pull_request") or {}
        pr_number = pr.get("number")
        if not pr_number:
            result = {"ok": True, "skipped": "no_pr_number"}
        elif action == "closed":
            next_state = "merged" if pr.get("merged") else "closed"
            updated = append_autofix_pr_state_by_number(
                db, matched.id, int(pr_number), next_status=next_state, commit=True
            )
            result = {"ok": True, "action": action, "pr_number": int(pr_number), "next_state": next_state, "updated": updated}
        else:
            result = {"ok": True, "ignored_action": action, "pr_number": int(pr_number)}
        result["delivery"] = x_github_delivery
        log_action("WEBHOOK", "github_pull_request", target=matched.name, status=200, extra=result)
        return result

    result = project_svc.handle_github_push_event(db, payload=payload, project=matched)
    result["delivery"] = x_github_delivery
    log_action(
        "WEBHOOK",
        "github_push",
        target=matched.name,
        status=200,
        extra={
            "project_id": matched.id,
            "repo": matched.github_repo_full_name,
            "delivery": x_github_delivery,
            "queued": result.get("queued"),
            "reason": result.get("reason"),
        },
    )
    return result
