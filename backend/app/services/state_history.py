"""Unified SHA-256 hash-chained Entity State History ledger service for VERITAS v2."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
from datetime import datetime
from typing import Any, Iterable
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.time import ensure_utc, to_iso_utc, utcnow
from app.models.ledger_v2 import EntityStateHistory

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64


def _canonical_fields(fields: dict[str, Any] | None) -> str:
    if not fields:
        return "{}"
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str)


def compute_record_hash(
    *,
    prev_hash: str,
    event_id: str,
    entity_type: str,
    entity_id: str,
    version_seq: int,
    prev_status: str | None,
    next_status: str | None,
    changed_fields: dict[str, Any] | None,
    reason: str | None,
    actor_user_id: str | None,
    valid_from: datetime,
) -> str:
    canonical = "|".join(
        [
            prev_hash,
            event_id,
            entity_type,
            entity_id,
            str(int(version_seq)),
            prev_status or "",
            next_status or "",
            _canonical_fields(changed_fields),
            (reason or "").strip(),
            actor_user_id or "",
            to_iso_utc(ensure_utc(valid_from)) or "",
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _acquire_chain_lock(db: Session) -> None:
    """Serialize hash-chain head reads under PostgreSQL concurrent writes."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext('veritas_entity_state_history'))"))


def append_state_history(
    db: Session,
    *,
    entity_type: str,
    entity_id: str,
    version_seq: int = 1,
    prev_status: str | None = None,
    next_status: str | None = None,
    changed_fields: dict[str, Any] | None = None,
    reason: str | None = None,
    actor_user_id: str | None = None,
    actor_role: str | None = None,
    correlation_id: str | None = None,
    ip_address: str | None = None,
    valid_from: datetime | None = None,
) -> EntityStateHistory:
    """Append an immutable, SHA-256 hash-chained state transition into `entity_state_history`."""
    _acquire_chain_lock(db)
    now = utcnow()
    eff_valid = ensure_utc(valid_from) or now
    event_id = str(uuid4())

    latest_hash = db.scalar(
        select(EntityStateHistory.record_hash)
        .order_by(EntityStateHistory.ledger_seq.desc())
        .limit(1)
    )
    prev_hash = latest_hash or GENESIS_HASH
    rec_hash = compute_record_hash(
        prev_hash=prev_hash,
        event_id=event_id,
        entity_type=entity_type,
        entity_id=entity_id,
        version_seq=version_seq,
        prev_status=prev_status,
        next_status=next_status,
        changed_fields=changed_fields,
        reason=reason,
        actor_user_id=actor_user_id,
        valid_from=eff_valid,
    )
    row = EntityStateHistory(
        event_id=event_id,
        entity_type=entity_type[:48],
        entity_id=str(entity_id)[:128],
        version_seq=int(version_seq),
        prev_status=prev_status[:64] if prev_status else None,
        next_status=next_status[:64] if next_status else None,
        changed_fields_json=changed_fields if changed_fields else None,
        reason=(reason or "").strip()[:512] or None,
        actor_user_id=actor_user_id,
        actor_role=actor_role[:32] if actor_role else None,
        correlation_id=correlation_id[:64] if correlation_id else None,
        ip_address=ip_address[:64] if ip_address else None,
        valid_from=eff_valid,
        recorded_at=now,
        prev_hash=prev_hash,
        record_hash=rec_hash,
    )
    db.add(row)
    db.flush()
    return row


def query_state_history(
    db: Session,
    *,
    entity_type: str | None = None,
    entity_id: str | None = None,
    actor_user_id: str | None = None,
    next_status: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    stmt = select(EntityStateHistory)
    count_stmt = select(func.count()).select_from(EntityStateHistory)

    if entity_type:
        stmt = stmt.where(EntityStateHistory.entity_type == entity_type.strip())
        count_stmt = count_stmt.where(EntityStateHistory.entity_type == entity_type.strip())
    if entity_id:
        stmt = stmt.where(EntityStateHistory.entity_id == entity_id.strip())
        count_stmt = count_stmt.where(EntityStateHistory.entity_id == entity_id.strip())
    if actor_user_id:
        stmt = stmt.where(EntityStateHistory.actor_user_id == actor_user_id.strip())
        count_stmt = count_stmt.where(EntityStateHistory.actor_user_id == actor_user_id.strip())
    if next_status:
        stmt = stmt.where(EntityStateHistory.next_status == next_status.strip())
        count_stmt = count_stmt.where(EntityStateHistory.next_status == next_status.strip())

    total = db.scalar(count_stmt) or 0
    rows = list(
        db.scalars(
            stmt.order_by(EntityStateHistory.ledger_seq.desc())
            .offset(max(0, (page - 1) * page_size))
            .limit(min(max(1, page_size), 500))
        ).all()
    )

    # Resolve actor emails cleanly via v_users_current SQL view
    actor_ids = sorted({r.actor_user_id for r in rows if r.actor_user_id})
    actor_map: dict[str, dict[str, str | None]] = {}
    if actor_ids:
        placeholders = ", ".join(f":u_{i}" for i in range(len(actor_ids)))
        params = {f"u_{i}": uid for i, uid in enumerate(actor_ids)}
        res = db.execute(
            text(f"SELECT id, email, display_name FROM v_users_current WHERE id IN ({placeholders})"),
            params,
        ).mappings().all()
        for m in res:
            actor_map[m["id"]] = {"email": m["email"], "display_name": m["display_name"]}

    items = []
    for r in rows:
        actor = actor_map.get(r.actor_user_id or "", {})
        items.append(
            {
                "ledger_seq": r.ledger_seq,
                "event_id": r.event_id,
                "entity_type": r.entity_type,
                "entity_id": r.entity_id,
                "version_seq": r.version_seq,
                "prev_status": r.prev_status,
                "next_status": r.next_status,
                "changed_fields": r.changed_fields_json or {},
                "reason": r.reason,
                "actor_user_id": r.actor_user_id,
                "actor_email": actor.get("email"),
                "actor_name": actor.get("display_name"),
                "actor_role": r.actor_role,
                "correlation_id": r.correlation_id,
                "ip_address": r.ip_address,
                "valid_from": to_iso_utc(r.valid_from),
                "recorded_at": to_iso_utc(r.recorded_at),
                "prev_hash": r.prev_hash,
                "record_hash": r.record_hash,
            }
        )
    return {"items": items, "total": total, "page": page, "page_size": page_size}


def iter_state_history_csv(
    db: Session,
    *,
    entity_type: str | None = None,
    entity_id: str | None = None,
    actor_user_id: str | None = None,
    limit: int = 5000,
) -> Iterable[str]:
    result = query_state_history(
        db,
        entity_type=entity_type,
        entity_id=entity_id,
        actor_user_id=actor_user_id,
        page=1,
        page_size=min(max(limit, 1), 10000),
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "ledger_seq",
            "event_id",
            "recorded_at",
            "valid_from",
            "entity_type",
            "entity_id",
            "version_seq",
            "prev_status",
            "next_status",
            "actor_user_id",
            "actor_email",
            "actor_role",
            "ip_address",
            "reason",
            "changed_fields",
            "prev_hash",
            "record_hash",
        ]
    )
    yield buf.getvalue()
    buf.seek(0)
    buf.truncate(0)

    for item in result["items"]:
        writer.writerow(
            [
                item["ledger_seq"],
                item["event_id"],
                item["recorded_at"] or "",
                item["valid_from"] or "",
                item["entity_type"],
                item["entity_id"],
                item["version_seq"],
                item["prev_status"] or "",
                item["next_status"] or "",
                item["actor_user_id"] or "",
                item["actor_email"] or "",
                item["actor_role"] or "",
                item["ip_address"] or "",
                item["reason"] or "",
                _canonical_fields(item["changed_fields"]),
                item["prev_hash"],
                item["record_hash"],
            ]
        )
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)


def verify_state_history_chain(db: Session) -> dict[str, Any]:
    """Verify full SHA-256 hash chain integrity across `entity_state_history`."""
    rows = list(db.scalars(select(EntityStateHistory).order_by(EntityStateHistory.ledger_seq.asc())).all())
    expected_prev = GENESIS_HASH
    checked = 0
    for row in rows:
        checked += 1
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_records": checked,
                "broken_at_ledger_seq": row.ledger_seq,
                "error": "prev_hash_mismatch",
            }
        recomputed = compute_record_hash(
            prev_hash=row.prev_hash,
            event_id=row.event_id,
            entity_type=row.entity_type,
            entity_id=row.entity_id,
            version_seq=row.version_seq,
            prev_status=row.prev_status,
            next_status=row.next_status,
            changed_fields=row.changed_fields_json,
            reason=row.reason,
            actor_user_id=row.actor_user_id,
            valid_from=row.valid_from,
        )
        if row.record_hash != recomputed:
            return {
                "valid": False,
                "checked_records": checked,
                "broken_at_ledger_seq": row.ledger_seq,
                "error": "record_hash_mismatch",
            }
        expected_prev = row.record_hash

    return {
        "valid": True,
        "checked_records": checked,
        "head_hash": expected_prev if checked > 0 else GENESIS_HASH,
    }
