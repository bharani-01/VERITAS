from __future__ import annotations

import secrets
from datetime import timedelta
from typing import Any

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.security import token_hash
from app.core.time import utcnow
from app.models import OneTimeToken


def issue_token(db: Session, user: Any, token_type: str) -> str:
    now = utcnow()
    db.execute(
        update(OneTimeToken)
        .where(
            OneTimeToken.user_id == user.id,
            OneTimeToken.token_type == token_type,
            OneTimeToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    raw = secrets.token_urlsafe(32)
    db.add(
        OneTimeToken(
            user_id=user.id,
            token_type=token_type,
            token_hash=token_hash(raw),
            expires_at=now + timedelta(minutes=30),
        )
    )
    return raw
