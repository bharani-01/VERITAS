from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path


_ENV_CANDIDATES = [
    Path(__file__).resolve().parents[2] / ".env",  # backend/.env
    Path.cwd() / "backend" / ".env",
    Path.cwd() / ".env",
]


def _env_path() -> Path:
    for path in _ENV_CANDIDATES:
        if path.is_file():
            return path
    return _ENV_CANDIDATES[0]


_ENV_PATH = _env_path()


def _parse_env_file(path: Path) -> dict[str, str]:
    """Minimal .env parser (ASCII/UTF-8). Does not depend on python-dotenv quirks."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    text = path.read_text(encoding="utf-8-sig")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def reload_env() -> Path:
    """Load backend/.env into os.environ without clobbering already-set process vars.

    Process environment (including test setup) wins over the file so local/tests
    can override bootstrap credentials safely.
    """
    global _ENV_PATH
    path = _env_path()
    _ENV_PATH = path
    for key, value in _parse_env_file(path).items():
        os.environ.setdefault(key, value)
    try:
        from dotenv import load_dotenv

        if path.is_file():
            load_dotenv(path, override=False, encoding="utf-8-sig")
    except Exception as exc:
        logging.getLogger(__name__).debug("dotenv reload skipped: %s", exc)
    return path


reload_env()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./veritas.db")
APP_ENV = os.getenv("APP_ENV", "development").lower()
COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "true" if APP_ENV == "production" else "false").lower() == "true"
PUBLIC_APP_URL = os.getenv("PUBLIC_APP_URL", "http://localhost:8000").rstrip("/")
SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "24"))
BOOTSTRAP = {
    "email": os.getenv("VERITAS_BOOTSTRAP_ADMIN_EMAIL", ""),
    "password": os.getenv("VERITAS_BOOTSTRAP_ADMIN_PASSWORD", ""),
    "name": os.getenv("VERITAS_BOOTSTRAP_ADMIN_NAME", ""),
}
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
RESEND_FROM_EMAIL = os.getenv("RESEND_FROM_EMAIL", "VERITAS <onboarding@resend.dev>")
# Ops inbox for missing scan engines / app-side scan failures (not a secret).
OPS_ALERT_EMAIL = (os.getenv("OPS_ALERT_EMAIL") or "bharanisri73@gmail.com").strip()

TOKEN_ENCRYPTION_SECRET = os.getenv("TOKEN_ENCRYPTION_SECRET", "") or os.getenv(
    "VERITAS_BOOTSTRAP_ADMIN_PASSWORD", "veritas-dev-token-secret-change-me"
)

# Optional Phase 3/4 AI (Groq primary, top free OpenRouter models fallback; fail-open when unset).
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "") or os.getenv("AI_API_KEY", "")
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
GROQ_REPORT_MODEL = os.getenv("GROQ_REPORT_MODEL", "") or GROQ_MODEL
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
OPENROUTER_TOOL_FREE_MODELS = (
    "meta/muse-ember-1.1:free",
    "nvidia/nemotron-3.5-super-vl:free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "z-ai/glm-5.3:free",
)
OPENROUTER_FREE_MODELS = (
    *OPENROUTER_TOOL_FREE_MODELS,
    "google/gemma-4-31b-it:free",
    "openrouter/free",
)
OPENROUTER_REPORT_MODEL = os.getenv("OPENROUTER_REPORT_MODEL", "").strip() or OPENROUTER_FREE_MODELS[0]

# Phase 4 scan quotas (per user)
SCAN_RATE_LIMIT = int(os.getenv("SCAN_RATE_LIMIT", "10"))
SCAN_RATE_WINDOW_SECONDS = int(os.getenv("SCAN_RATE_WINDOW_SECONDS", "3600"))
SCAN_CONCURRENT_LIMIT = int(os.getenv("SCAN_CONCURRENT_LIMIT", "2"))

# Admin host file manager
FS_DOWNLOAD_MAX_BYTES = int(os.getenv("FS_DOWNLOAD_MAX_BYTES", str(100 * 1024 * 1024)))
FS_BLOCKED_NAMES = os.getenv(
    "FS_BLOCKED_NAMES",
    ".env,.env.local,.env.production,id_rsa,id_ed25519,id_ecdsa,shadow,gshadow,sudoers,credentials.json",
)

# Scan clone/workdir root. Prefer a large mounted volume (e.g. /data/veritas-scans).
# Falls back to the process temp dir when unset.
def scan_workdir_root() -> str:
    reload_env()
    explicit = (os.getenv("VERITAS_SCAN_ROOT") or "").strip()
    if explicit:
        return explicit
    return str(Path(tempfile.gettempdir()) / "veritas-scans")


def github_client_id() -> str:
    reload_env()
    return (os.getenv("GITHUB_CLIENT_ID") or "").strip()


def github_client_secret() -> str:
    reload_env()
    return (os.getenv("GITHUB_CLIENT_SECRET") or "").strip()


def github_redirect_uri() -> str:
    reload_env()
    explicit = (os.getenv("GITHUB_REDIRECT_URI") or "").strip()
    if explicit:
        return explicit
    public = (os.getenv("PUBLIC_APP_URL") or "http://localhost:8000").rstrip("/")
    return f"{public}/workspace/github/callback"


def github_env_file_found() -> bool:
    return _env_path().is_file()


# Back-compat aliases
GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID", "") or ""
GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET", "") or ""
GITHUB_REDIRECT_URI = os.getenv("GITHUB_REDIRECT_URI", "") or github_redirect_uri()


def github_app_id() -> str:
    reload_env()
    return (os.getenv("GITHUB_APP_ID") or "").strip()


def github_app_slug() -> str:
    reload_env()
    return (os.getenv("GITHUB_APP_SLUG") or "veritas-autofix").strip()


def github_app_private_key() -> str:
    reload_env()
    pem = (os.getenv("GITHUB_APP_PRIVATE_KEY_PEM") or "").strip()
    if pem:
        return pem.replace("\\n", "\n")
    key_path = (os.getenv("GITHUB_APP_PRIVATE_KEY_PATH") or "").strip()
    if key_path:
        p = Path(key_path)
        if p.is_file():
            try:
                return p.read_text(encoding="utf-8").strip()
            except Exception:
                return ""
    return ""


def autofix_bot_name() -> str:
    reload_env()
    return (os.getenv("VERITAS_AUTOFIX_BOT_NAME") or "veritas-autofix[bot]").strip()


def autofix_bot_email() -> str:
    reload_env()
    return (
        os.getenv("VERITAS_AUTOFIX_BOT_EMAIL") or "370767269+veritas-autofix[bot]@users.noreply.github.com"
    ).strip()


def github_bot_token() -> str:
    """Optional dedicated GitHub bot account PAT (`veritas-autofix`) for PRs & contributor attribution."""
    reload_env()
    return (os.getenv("GITHUB_BOT_TOKEN") or "").strip()
