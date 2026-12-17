from __future__ import annotations

import os
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import APP_ENV, OPS_ALERT_EMAIL, PUBLIC_APP_URL, RESEND_API_KEY, RESEND_FROM_EMAIL
from app.services import email_templates as templates
from app.services.store_identity import append_email_delivery_status, create_email_delivery
from app.services.tokens import issue_token

RESEND_EMAILS_URL = "https://api.resend.com/emails"


def _is_test_or_sink_delivery() -> bool:
    """Block live outbound email during automated tests or explicit sink modes."""
    runtime_env = (os.getenv("APP_ENV") or APP_ENV or "").strip().lower()
    delivery_mode = (os.getenv("EMAIL_DELIVERY_MODE") or "").strip().lower()
    if delivery_mode in {"sink", "disabled", "off", "test"}:
        return True
    if runtime_env == "test":
        return True
    if "PYTEST_CURRENT_TEST" in os.environ and delivery_mode != "live":
        return True
    return False


def send_email_address(
    db: Session,
    *,
    to_email: str,
    template: str,
    subject: str,
    html: str,
    user_id: str | None = None,
) -> None:
    """Send transactional mail to an arbitrary address (ops alerts, etc.)."""
    dest = (to_email or "").strip()
    if not dest:
        return
    delivery = create_email_delivery(
        db,
        user_id=user_id,
        recipient_email=dest,
        template=template,
        initial_status="queued",
    )
    if _is_test_or_sink_delivery() or not RESEND_API_KEY:
        return
    payload = {
        "from": RESEND_FROM_EMAIL,
        "to": [dest],
        "subject": subject,
        "html": html,
    }
    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(
                RESEND_EMAILS_URL,
                json=payload,
                headers={
                    "Authorization": f"Bearer {RESEND_API_KEY}",
                    "User-Agent": "VERITAS/0.2",
                },
            )
            response.raise_for_status()
            result = response.json()
            append_email_delivery_status(
                db,
                delivery.id,
                delivery_status="sent",
                provider_message_id=result.get("id"),
            )
    except (httpx.HTTPError, ValueError, TypeError):
        append_email_delivery_status(
            db,
            delivery.id,
            delivery_status="failed",
        )


def send_email(db: Session, user: Any, template: str, subject: str, html: str) -> None:
    send_email_address(
        db,
        to_email=user.email,
        template=template,
        subject=subject,
        html=html,
        user_id=user.id,
    )


def send_message(db: Session, user: Any, message: templates.EmailMessage) -> None:
    send_email(db, user, message.template, message.subject, message.html)


def send_token_email(db: Session, user: Any, token_type: str) -> None:
    raw = issue_token(db, user, token_type)
    if token_type == "verification":
        msg = templates.verification_email(
            display_name=user.display_name,
            verify_url=f"{PUBLIC_APP_URL}/verify?token={raw}",
        )
    else:
        msg = templates.password_reset_email(
            display_name=user.display_name,
            reset_url=f"{PUBLIC_APP_URL}/reset?token={raw}",
        )
    send_message(db, user, msg)


def send_password_changed(db: Session, user: Any) -> None:
    send_message(
        db,
        user,
        templates.password_changed_email(
            display_name=user.display_name,
            sign_in_url=f"{PUBLIC_APP_URL}/",
        ),
    )


def send_account_status(db: Session, user: Any, status: str) -> None:
    send_message(
        db,
        user,
        templates.account_status_email(
            display_name=user.display_name,
            status=status,
            sign_in_url=f"{PUBLIC_APP_URL}/",
        ),
    )


def send_admin_approval_required(db: Session, admin: Any, applicant: Any) -> None:
    send_message(
        db,
        admin,
        templates.admin_approval_required_email(
            applicant_name=applicant.display_name,
            applicant_email=applicant.email,
            directory_url=f"{PUBLIC_APP_URL}/admin/directory",
        ),
    )


def send_scan_finished(
    db: Session,
    user: Any,
    *,
    project_name: str,
    project_id: str,
    scan_id: str,
    status: str,
    findings_count: int,
    scan_mode: str,
) -> None:
    send_message(
        db,
        user,
        templates.scan_finished_email(
            display_name=user.display_name,
            project_name=project_name,
            status=status,
            findings_count=findings_count,
            scan_mode=scan_mode,
            report_url=f"{PUBLIC_APP_URL}/user/projects/{project_id}/scans/{scan_id}",
        ),
    )


def send_ops_scan_alert(
    db: Session,
    *,
    project_name: str,
    project_id: str,
    scan_id: str,
    status: str,
    owner_email: str | None,
    triggered_by: str | None = None,
    issues: list[str],
) -> None:
    """Notify ops inbox about missing engines or app-side scan failures. Fail-open."""
    if not issues:
        return
    to_email = OPS_ALERT_EMAIL
    if not to_email:
        return
    msg = templates.ops_scan_alert_email(
        project_name=project_name,
        scan_id=scan_id,
        status=status,
        owner_email=owner_email,
        triggered_by=triggered_by,
        issues=issues,
        report_url=f"{PUBLIC_APP_URL}/user/projects/{project_id}/scans/{scan_id}",
    )
    send_email_address(
        db,
        to_email=to_email,
        template=msg.template,
        subject=msg.subject,
        html=msg.html,
        user_id=None,
    )


def send_project_invite(
    db: Session,
    user: Any,
    *,
    inviter_name: str,
    project_name: str,
    project_id: str,
    role_label: str,
    requires_acceptance: bool,
) -> None:
    target_url = (
        f"{PUBLIC_APP_URL}/user/invites/{project_id}"
        if requires_acceptance
        else f"{PUBLIC_APP_URL}/user/projects/{project_id}"
    )
    send_message(
        db,
        user,
        templates.project_invite_email(
            display_name=user.display_name,
            inviter_name=inviter_name,
            project_name=project_name,
            role_label=role_label,
            requires_acceptance=requires_acceptance,
            action_url=target_url,
        ),
    )
