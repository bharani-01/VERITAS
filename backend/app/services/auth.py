from __future__ import annotations

import os
import secrets
from datetime import timedelta
from typing import Any

from fastapi import Request
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from app.core import database as db
from app.core.config import BOOTSTRAP, SESSION_TTL_HOURS
from app.core.security import normalize_email, password_hasher, token_hash
from app.core.time import utcnow
from app.db.ledger_ddl import apply_v2_ledger_ddl
from app.models import AuthSession
from app.services.audit import audit, snapshot
from app.services.profile import allocate_username
from app.services.store_identity import create_user, get_user_by_email


def ensure_schema() -> None:
    """Ensure the v2 normalized immutable ledger schema, views & triggers exist."""
    inspector = inspect(db.engine)
    if not inspector.has_table("users_hub") or db.engine.dialect.name == "sqlite":
        apply_v2_ledger_ddl(db.engine)


def apply_phase6a_schema_migrations(_: Any = None) -> None:
    ensure_schema()


def apply_phase6b_schema_migrations(_: Any = None) -> None:
    ensure_schema()


def apply_phase6c_schema_migrations(_: Any = None) -> None:
    ensure_schema()


def active_admin_count(session: Session) -> int:
    return int(
        session.execute(
            text("SELECT COUNT(*) FROM v_users_current WHERE role = 'admin' AND status = 'active'")
        ).scalar()
        or 0
    )


def create_session(session: Session, user: Any, request: Request) -> str:
    raw = secrets.token_urlsafe(48)
    session.add(
        AuthSession(
            user_id=user.id,
            token_hash=token_hash(raw),
            expires_at=utcnow() + timedelta(hours=SESSION_TTL_HOURS),
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
    )
    return raw


def bootstrap_admin(session: Session | None = None) -> None:
    def _bootstrap_one(sess: Session, email: str, password: str, name: str) -> None:
        if not (email and password):
            return
        norm_email = normalize_email(email)
        if get_user_by_email(sess, norm_email):
            return
        if len(password) < 12:
            raise RuntimeError("VERITAS bootstrap administrator password must be at least 12 characters.")
        now = utcnow()
        admin = create_user(
            sess,
            email=norm_email,
            password_hash=password_hasher.hash(password),
            display_name=name.strip(),
            username=allocate_username(sess, norm_email.split("@")[0] or "admin"),
            avatar="forest",
            role="admin",
            status="active",
            email_verified_at=now,
            approved_at=now,
            force_password_reset=True,
            reason="bootstrap_admin_created",
            commit=False,
        )
        audit(sess, None, "bootstrap_admin_created", target=admin, after=snapshot(admin))
        sess.commit()

    def _run(sess: Session) -> None:
        v_email = os.getenv("VERITAS_BOOTSTRAP_ADMIN_EMAIL") or BOOTSTRAP.get("email") or ""
        v_pass = os.getenv("VERITAS_BOOTSTRAP_ADMIN_PASSWORD") or BOOTSTRAP.get("password") or ""
        v_name = os.getenv("VERITAS_BOOTSTRAP_ADMIN_NAME") or BOOTSTRAP.get("name") or "Administrator"
        _bootstrap_one(sess, v_email, v_pass, v_name)

        b_email = os.getenv("BOOTSTRAP_ADMIN_EMAIL") or ""
        b_pass = os.getenv("BOOTSTRAP_ADMIN_PASSWORD") or ""
        b_name = os.getenv("BOOTSTRAP_ADMIN_NAME") or "Administrator"
        if b_email and b_email != v_email:
            _bootstrap_one(sess, b_email, b_pass, b_name)

    if session is not None:
        _run(session)
    else:
        with db.SessionLocal() as s:
            _run(s)


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def bootstrap_admin_account(session: Session | None = None) -> None:
    bootstrap_admin(session)
