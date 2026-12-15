"""Structured rotating file logging for VERITAS application events and actions."""

from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

_DEFAULT_LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
_CTRL_CHARS_RE = re.compile(r"[\r\n\x00-\x1f\x7f]+")
_SENSITIVE_KEY_RE = re.compile(r"(password|secret|token|cookie|authorization|api_key)", re.I)
_LOCK = threading.Lock()
_CONFIGURED_DIR: Path | None = None

ACTIONS_LOGGER_NAME = "veritas.actions"


class _UtcFormatter(logging.Formatter):
    converter = time.gmtime


def resolve_log_dir() -> Path:
    custom = (os.getenv("VERITAS_LOG_DIR") or "").strip()
    if custom:
        return Path(custom)
    if (os.getenv("APP_ENV") or "").strip().lower() == "test":
        return Path(tempfile.gettempdir()) / "veritas-test-logs"
    return _DEFAULT_LOG_DIR


def _resolve_log_level() -> int:
    raw = (os.getenv("VERITAS_LOG_LEVEL") or "INFO").strip().upper()
    return getattr(logging, raw, logging.INFO)


def _sanitize_value(value: Any, *, max_len: int = 360) -> str:
    cleaned = _CTRL_CHARS_RE.sub(" ", str(value)).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def _format_kv(key: str, value: Any) -> str:
    text = _sanitize_value(value)
    if not text:
        return f'{key}=""'
    if any(ch.isspace() or ch in ('"', "=") for ch in text):
        escaped = text.replace('"', '\\"')
        return f'{key}="{escaped}"'
    return f"{key}={text}"


def _detach_veritas_handlers(target_logger: logging.Logger) -> None:
    for handler in list(target_logger.handlers):
        if getattr(handler, "_veritas_managed", False):
            target_logger.removeHandler(handler)
            handler.close()


def configure_logging(*, force: bool = False) -> Path:
    """Attach rotating .log handlers for application logs (`veritas.log`) and actions (`veritas-actions.log`)."""
    global _CONFIGURED_DIR
    log_dir = resolve_log_dir()
    with _LOCK:
        if not force and _CONFIGURED_DIR == log_dir:
            app_logger = logging.getLogger("app")
            actions_logger = logging.getLogger(ACTIONS_LOGGER_NAME)
            if any(getattr(h, "_veritas_managed", False) for h in app_logger.handlers) and any(
                getattr(h, "_veritas_managed", False) for h in actions_logger.handlers
            ):
                return log_dir

        log_dir.mkdir(parents=True, exist_ok=True)
        level = _resolve_log_level()

        app_logger = logging.getLogger("app")
        app_logger.setLevel(level)
        _detach_veritas_handlers(app_logger)
        app_handler = RotatingFileHandler(
            log_dir / "veritas.log",
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        app_handler.setLevel(level)
        app_handler.setFormatter(
            _UtcFormatter(
                fmt="%(asctime)sZ | %(levelname)-7s | %(name)s:%(lineno)d | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
        app_handler._veritas_managed = True  # type: ignore[attr-defined]
        app_logger.addHandler(app_handler)

        actions_logger = logging.getLogger(ACTIONS_LOGGER_NAME)
        actions_logger.setLevel(logging.INFO)
        actions_logger.propagate = False
        _detach_veritas_handlers(actions_logger)
        actions_handler = RotatingFileHandler(
            log_dir / "veritas-actions.log",
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        actions_handler.setLevel(logging.INFO)
        actions_handler.setFormatter(
            _UtcFormatter(
                fmt="%(asctime)sZ | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
        actions_handler._veritas_managed = True  # type: ignore[attr-defined]
        actions_logger.addHandler(actions_handler)

        _CONFIGURED_DIR = log_dir
        return log_dir


def log_action(
    kind: str,
    action: str,
    *,
    actor: str | None = None,
    target: str | None = None,
    method: str | None = None,
    path: str | None = None,
    status: int | str | None = None,
    ip: str | None = None,
    detail: str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Append a single structured action record to `veritas-actions.log`."""
    configure_logging()
    parts: list[str] = [
        f"{_sanitize_value(kind, max_len=24).upper():<9}",
        _format_kv("action", action),
    ]
    if method:
        parts.append(_format_kv("method", method.upper()))
    if path:
        parts.append(_format_kv("path", path))
    if status is not None:
        parts.append(_format_kv("status", status))
    if actor:
        parts.append(_format_kv("actor", actor))
    if target:
        parts.append(_format_kv("target", target))
    if ip:
        parts.append(_format_kv("ip", ip))
    if extra:
        for k, v in extra.items():
            if v is None or _SENSITIVE_KEY_RE.search(k):
                continue
            parts.append(_format_kv(_sanitize_value(k, max_len=40), v))
    if detail:
        parts.append(_format_kv("detail", detail))

    logging.getLogger(ACTIONS_LOGGER_NAME).info(" | ".join(parts))
