from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime
from typing import Any

from fastapi import WebSocket
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.time import to_iso_utc
from app.models import Project, ProjectMember, Scan

logger = logging.getLogger(__name__)


def _json_default(obj: Any) -> str:
    if isinstance(obj, datetime):
        return to_iso_utc(obj)
    return str(obj)


class WorkspaceBroadcaster:
    """Manages active WebSocket connections from workspace users and broadcasts live scan updates."""

    def __init__(self) -> None:
        self._connections: dict[WebSocket, str] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket, user_id: str) -> None:
        await websocket.accept()
        self._connections[websocket] = user_id

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections.pop(websocket, None)

    async def _send_to_users(self, user_ids: set[str], text_payload: str) -> None:
        if not self._connections or not user_ids:
            return
        dead: list[WebSocket] = []
        for ws, uid in list(self._connections.items()):
            if uid not in user_ids:
                continue
            try:
                await ws.send_text(text_payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.pop(ws, None)

    def _schedule_send(self, user_ids: set[str], payload_dict: dict[str, Any]) -> None:
        if not self._connections or not user_ids:
            return
        loop = self._loop
        if not loop or not loop.is_running():
            return
        try:
            text = json.dumps(payload_dict, default=_json_default)
            asyncio.run_coroutine_threadsafe(self._send_to_users(user_ids, text), loop)
        except Exception as exc:
            logger.debug("Workspace websocket schedule skipped: %s", exc)

    def resolve_scan_recipients(self, db: Session, scan: Scan) -> tuple[Project | None, set[str]]:
        project = db.get(Project, scan.project_id)
        if not project:
            return None, set()
        user_ids: set[str] = {project.owner_user_id}
        if scan.created_by_user_id:
            user_ids.add(scan.created_by_user_id)
        for uid in db.scalars(
            select(ProjectMember.user_id).where(
                ProjectMember.project_id == project.id,
                ProjectMember.invite_status == "accepted",
            )
        ).all():
            if uid:
                user_ids.add(uid)
        return project, user_ids

    def broadcast_to_users(self, user_ids: set[str], payload: dict[str, Any]) -> None:
        if not self._connections or not user_ids:
            return
        self._schedule_send(user_ids, payload)

    def broadcast_project_members_updated(
        self,
        db: Session,
        project_id: str,
        *,
        extra_user_ids: set[str] | None = None,
    ) -> None:
        if not self._connections:
            return
        try:
            project = db.get(Project, project_id)
            if not project:
                return
            user_ids: set[str] = {project.owner_user_id}
            for uid in db.scalars(
                select(ProjectMember.user_id).where(ProjectMember.project_id == project.id)
            ).all():
                if uid:
                    user_ids.add(uid)
            if extra_user_ids:
                user_ids.update(extra_user_ids)
            self._schedule_send(
                user_ids,
                {"type": "project_members_updated", "project_id": project.id},
            )
        except Exception as exc:
            logger.debug("Workspace member broadcast skipped: %s", exc)

    def broadcast_scan(self, db: Session, scan: Scan) -> None:
        if not self._connections:
            return
        try:
            from app.services.projects import public_scan

            project, user_ids = self.resolve_scan_recipients(db, scan)
            if not project or not user_ids:
                return

            self._schedule_send(
                user_ids,
                {
                    "type": "scan_updated",
                    "project_id": scan.project_id,
                    "scan_id": scan.id,
                    "scan": public_scan(scan, project.name),
                },
            )
        except Exception as exc:
            logger.debug("Workspace scan broadcast skipped: %s", exc)

    def broadcast_ai_event_to_users(
        self,
        user_ids: set[str],
        *,
        event_type: str,
        project_id: str,
        scan_id: str,
        data: dict[str, Any],
    ) -> None:
        """Broadcast live AI summary status/delta/completion events without per-token DB lookups."""
        if not self._connections or not user_ids:
            return
        payload = {
            "type": event_type,
            "project_id": project_id,
            "scan_id": scan_id,
            **data,
        }
        self._schedule_send(user_ids, payload)


workspace_broadcaster = WorkspaceBroadcaster()
