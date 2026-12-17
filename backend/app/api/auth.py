from __future__ import annotations

from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import COOKIE_SECURE, SESSION_TTL_HOURS
from app.core.database import db_session
from app.core.rate_limit import check_rate_limit
from app.core.security import normalize_email, password_hasher, token_hash
from app.core.time import is_expired, utcnow
from app.models import AuthSession, OneTimeToken
from app.schemas import EmailInput, LoginInput, ProfileUpdate, ResetInput, SignupInput, TokenInput
from app.services.audit import audit, public_user, snapshot
from app.services.auth import create_session
from app.services.email import (
    send_account_status,
    send_admin_approval_required,
    send_password_changed,
    send_token_email,
)
from app.services.profile import allocate_username, validate_avatar, validate_username
from app.services.store_common import UserView
from app.services.store_identity import (
    append_user_credential,
    append_user_governance,
    append_user_identity,
    append_user_login,
    create_user,
    get_system_setting,
    get_user_by_email,
    get_user_by_id,
    get_user_by_username,
    list_users,
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/signup", status_code=202)
def signup(body: SignupInput, request: Request, db: Session = Depends(db_session)):
    check_rate_limit(db, request, f"signup:{request.client.host if request.client else 'unknown'}", 5, 3600)
    email = normalize_email(str(body.email))
    if get_user_by_email(db, email):
        return {"message": "If this email can be registered, a verification message has been sent."}
    user = create_user(
        db,
        email=email,
        password_hash=password_hasher.hash(body.password),
        display_name=body.display_name.strip(),
        username=allocate_username(db, email.split("@")[0] or body.display_name),
        avatar="slate",
        status="pending_verification",
        reason="user_signed_up",
        commit=False,
    )
    audit(db, request, "user_signed_up", target=user, after=snapshot(user), status_code=202)
    send_token_email(db, user, "verification")
    db.commit()
    return {"message": "If this email can be registered, a verification message has been sent."}


@router.post("/login")
def login(body: LoginInput, request: Request, response: Response, db: Session = Depends(db_session)):
    check_rate_limit(db, request, f"login:{request.client.host if request.client else 'unknown'}", 10, 900)
    user = get_user_by_email(db, normalize_email(str(body.email)))
    valid = False
    if user:
        try:
            valid = password_hasher.verify(user.password_hash, body.password)
        except VerifyMismatchError:
            valid = False
    if not user or not valid:
        audit(db, request, "login_failed", target=user, status_code=401)
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if user.status != "active":
        labels = {
            "pending_verification": "Verify your email to continue.",
            "pending_approval": "Your account is awaiting administrator approval.",
            "rejected": "Your account is not approved for access.",
            "suspended": "Your account has been suspended by an administrator.",
            "deactivated": "Your account has been deactivated.",
        }
        audit(db, request, "login_blocked_status", target=user, after={"status": user.status}, status_code=403)
        db.commit()
        raise HTTPException(status_code=403, detail=labels.get(user.status, "Your account is not active."))
    raw = create_session(db, user, request)
    append_user_login(
        db,
        user.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        commit=False,
    )
    db.flush()
    user = get_user_by_id(db, user.id) or user
    audit(db, request, "login_succeeded", actor=user, target=user, status_code=200)
    db.commit()
    response.set_cookie(
        "veritas_session",
        raw,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=SESSION_TTL_HOURS * 3600,
        path="/",
    )
    return {"user": public_user(user)}


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    response: Response,
    veritas_session: str | None = Cookie(default=None),
    db: Session = Depends(db_session),
):
    if veritas_session:
        session = db.scalar(
            select(AuthSession).where(
                AuthSession.token_hash == token_hash(veritas_session),
                AuthSession.revoked_at.is_(None),
            )
        )
        if session:
            session.revoked_at = utcnow()
            user = get_user_by_id(db, session.user_id)
            audit(db, request, "logout", actor=user, target=user, status_code=204)
            db.commit()
    response.delete_cookie("veritas_session", path="/")


@router.get("/me")
def me(user: UserView = Depends(get_current_user)):
    return {"user": public_user(user)}


def _update_profile(body: ProfileUpdate, request: Request, user: UserView, db: Session) -> dict:
    check_rate_limit(db, request, f"profile:{request.client.host if request.client else 'unknown'}", 20, 900)
    before = snapshot(user)
    next_name = body.display_name.strip() if body.display_name is not None else None
    next_username: str | None = None
    if body.username is not None:
        username = validate_username(body.username)
        conflict = get_user_by_username(db, username)
        if conflict and conflict.id != user.id:
            raise HTTPException(status_code=409, detail="That username is already taken.")
        next_username = username
    next_avatar = validate_avatar(body.avatar) if body.avatar is not None else None
    updated = append_user_identity(
        db,
        user.id,
        display_name=next_name,
        username=next_username,
        avatar=next_avatar,
        actor_user_id=user.id,
        reason="profile_updated",
        commit=False,
    )
    audit(db, request, "profile_updated", actor=updated, target=updated, before=before, after=snapshot(updated), status_code=200)
    db.commit()
    return {"user": public_user(updated), "message": "Profile updated."}


@router.patch("/me")
@router.post("/me")
def update_me(
    body: ProfileUpdate,
    request: Request,
    user: UserView = Depends(get_current_user),
    db: Session = Depends(db_session),
):
    return _update_profile(body, request, user, db)


@router.post("/verify-email")
def verify_email(body: TokenInput, request: Request, db: Session = Depends(db_session)):
    check_rate_limit(db, request, f"verify:{request.client.host if request.client else 'unknown'}", 10, 900)
    record = db.scalar(
        select(OneTimeToken).where(
            OneTimeToken.token_type == "verification",
            OneTimeToken.token_hash == token_hash(body.token),
            OneTimeToken.used_at.is_(None),
        )
    )
    if not record or is_expired(record.expires_at):
        raise HTTPException(status_code=400, detail="This verification link is invalid or expired.")
    user = get_user_by_id(db, record.user_id)
    if not user:
        raise HTTPException(status_code=400, detail="This verification link is invalid or expired.")
    before = snapshot(user)
    now = utcnow()
    record.used_at = now
    auto_approve_row = get_system_setting(db, "auto_approve_on_signup")
    auto_approve = bool(auto_approve_row and auto_approve_row.value.strip().lower() == "true")
    if auto_approve:
        updated = append_user_governance(
            db,
            user.id,
            status="active",
            email_verified_at=now,
            approved_at=now,
            actor_user_id=user.id,
            reason="email_verified_auto_approved",
            commit=False,
        )
        audit(db, request, "email_verified", target=updated, before=before, after=snapshot(updated), status_code=200)
        audit(db, request, "user_auto_approved", target=updated, before=before, after=snapshot(updated), status_code=200)
        send_account_status(db, updated, "active")
        db.commit()
        return {"message": "Email verified. Your account is now active — you can sign in."}
    updated = append_user_governance(
        db,
        user.id,
        status="pending_approval",
        email_verified_at=now,
        actor_user_id=user.id,
        reason="email_verified",
        commit=False,
    )
    audit(db, request, "email_verified", target=updated, before=before, after=snapshot(updated), status_code=200)
    for admin in list_users(db, role="admin", status="active"):
        send_admin_approval_required(db, admin, updated)
    db.commit()
    return {"message": "Email verified. Your account is awaiting administrator approval."}


@router.post("/resend-verification", status_code=202)
def resend_verification(body: EmailInput, request: Request, db: Session = Depends(db_session)):
    check_rate_limit(db, request, f"resend:{request.client.host if request.client else 'unknown'}", 3, 3600)
    user = get_user_by_email(db, normalize_email(str(body.email)))
    if user and user.status == "pending_verification":
        send_token_email(db, user, "verification")
        audit(db, request, "verification_resent", target=user, status_code=202)
        db.commit()
    return {"message": "If the account needs verification, a message has been sent."}


@router.post("/password-reset/request", status_code=202)
def password_reset_request(body: EmailInput, request: Request, db: Session = Depends(db_session)):
    check_rate_limit(db, request, f"reset:{request.client.host if request.client else 'unknown'}", 3, 3600)
    user = get_user_by_email(db, normalize_email(str(body.email)))
    if user and user.status == "active":
        send_token_email(db, user, "password_reset")
        audit(db, request, "password_reset_requested", target=user, status_code=202)
        db.commit()
    return {"message": "If an active account uses this email, a reset message has been sent."}


@router.post("/password-reset/confirm")
def password_reset_confirm(body: ResetInput, request: Request, db: Session = Depends(db_session)):
    check_rate_limit(db, request, f"reset-confirm:{request.client.host if request.client else 'unknown'}", 5, 900)
    record = db.scalar(
        select(OneTimeToken).where(
            OneTimeToken.token_type == "password_reset",
            OneTimeToken.token_hash == token_hash(body.token),
            OneTimeToken.used_at.is_(None),
        )
    )
    if not record or is_expired(record.expires_at):
        raise HTTPException(status_code=400, detail="This reset link is invalid or expired.")
    user = get_user_by_id(db, record.user_id)
    if not user:
        raise HTTPException(status_code=400, detail="This reset link is invalid or expired.")
    now = utcnow()
    record.used_at = now
    updated = append_user_credential(
        db,
        user.id,
        password_hash=password_hasher.hash(body.password),
        force_password_reset=False,
        actor_user_id=user.id,
        reason="password_reset",
        commit=False,
    )
    db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    audit(db, request, "password_reset_completed", target=updated, status_code=200)
    send_password_changed(db, updated)
    db.commit()
    return {"message": "Password updated. Please sign in again."}
