from __future__ import annotations

import base64
from datetime import timedelta
import json
import logging
import re
import secrets
import time
from typing import Any
from urllib.parse import quote, urlencode

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import (
    autofix_bot_email,
    autofix_bot_name,
    github_app_id,
    github_app_private_key,
    github_app_slug,
    github_client_id,
    github_client_secret,
    github_env_file_found,
    github_redirect_uri,
)
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.time import ensure_utc, utcnow
from app.services.store_common import GitHubConnView
from app.services.store_identity import (
    get_active_github_connection,
    get_user_by_id,
    mark_github_connection_flags,
    upsert_github_connection,
)

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API = "https://api.github.com"

# Ephemeral OAuth state (process-local). Fine for single-process Phase 2; replace with Redis later if needed.
_oauth_states: dict[str, str] = {}


def github_configured() -> bool:
    return bool(github_client_id() and github_client_secret() and github_redirect_uri())


def github_app_configured() -> bool:
    return bool(github_app_id() and github_app_private_key())


def github_app_status() -> dict[str, Any]:
    """Presence-only status for VERITAS AutoFix Bot / GitHub App identity."""
    slug = github_app_slug() or "veritas-autofix"
    configured = github_app_configured()
    return {
        "bot_name": autofix_bot_name(),
        "bot_email": autofix_bot_email(),
        "github_app_configured": configured,
        "github_app_slug": slug,
        "install_url": f"https://github.com/apps/{slug}/installations/new" if configured else None,
        "default_mode": "github_app_bot" if configured else "oauth_bot_identity",
    }


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _build_github_app_jwt() -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    app_id = github_app_id()
    pem = github_app_private_key()
    if not app_id or not pem:
        raise RuntimeError("GitHub App credentials not configured.")
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url(
        json.dumps({"iat": now - 60, "exp": now + 540, "iss": app_id}, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    private_key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    sig = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr]
    return f"{header}.{payload}.{_b64url(sig)}"


def _github_app_headers() -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {_build_github_app_jwt()}",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _get_app_installation(
    owner_repo: str,
    *,
    client: httpx.Client | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Return GitHub App installation metadata for ``owner/repo``, or ``None`` if not installed."""
    if not github_app_configured():
        return None
    try:
        app_headers = headers or _github_app_headers()
        if client is not None:
            inst_resp = client.get(f"{GITHUB_API}/repos/{owner_repo}/installation", headers=app_headers)
        else:
            with httpx.Client(timeout=12.0) as local_client:
                inst_resp = local_client.get(f"{GITHUB_API}/repos/{owner_repo}/installation", headers=app_headers)
        if inst_resp.status_code != 200:
            return None
        data = inst_resp.json() or {}
        inst_id = data.get("id")
        if not inst_id:
            return None
        account = data.get("account") or {}
        return {
            "id": int(inst_id),
            "account_login": account.get("login"),
            "html_url": data.get("html_url"),
        }
    except Exception as exc:
        logging.getLogger(__name__).debug("GitHub App installation lookup skipped for %s: %s", owner_repo, str(exc)[:160])
    return None


def _resolve_app_installation_token(owner_repo: str) -> str | None:
    if not github_app_configured():
        return None
    try:
        app_headers = _github_app_headers()
        with httpx.Client(timeout=12.0) as client:
            inst = _get_app_installation(owner_repo, client=client, headers=app_headers)
            if not inst:
                return None
            tok_resp = client.post(
                f"{GITHUB_API}/app/installations/{inst['id']}/access_tokens",
                headers=app_headers,
            )
            if tok_resp.status_code in (200, 201):
                return (tok_resp.json() or {}).get("token")
    except Exception as exc:
        logging.getLogger(__name__).debug("GitHub App installation token unavailable for %s: %s", owner_repo, str(exc)[:160])
    return None


def bot_installation_status(*, repo_full_name: str | None = None) -> dict[str, Any]:
    """Check whether the VERITAS AutoFix GitHub App is installed on ``repo_full_name``."""
    normalized: str | None = None
    if repo_full_name is not None:
        cleaned = repo_full_name.strip().strip("/")
        if cleaned:
            if ".." in cleaned or not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", cleaned):
                raise HTTPException(status_code=400, detail="Repository must be in 'owner/name' format.")
            normalized = cleaned

    app_info = github_app_status()
    if not app_info["github_app_configured"]:
        return {
            "configured": False,
            "installed": False,
            "installation_id": None,
            "account_login": None,
            "installation_url": None,
            "bot_name": app_info["bot_name"],
            "github_app_slug": app_info["github_app_slug"],
            "install_url": None,
            "repo_full_name": normalized,
        }

    inst = _get_app_installation(normalized) if normalized else None
    return {
        "configured": True,
        "installed": bool(inst),
        "installation_id": inst["id"] if inst else None,
        "account_login": inst.get("account_login") if inst else None,
        "installation_url": inst.get("html_url") if inst else None,
        "bot_name": app_info["bot_name"],
        "github_app_slug": app_info["github_app_slug"],
        "install_url": app_info["install_url"],
        "repo_full_name": normalized,
    }


def resolve_bot_token(
    db: Session,
    repo_user: Any,
    *,
    full_name: str,
) -> tuple[str, str, GitHubConnView | None]:
    """Return `(token, actor_mode, oauth_conn)`: GitHub App `[bot]` when installed on repo, else owner OAuth."""
    _, _, owner_repo = _parse_owner_repo(full_name)
    app_tok = _resolve_app_installation_token(owner_repo)
    if app_tok:
        return app_tok, "github_app_bot", None
    conn, oauth_tok = _access_token(db, repo_user)
    return oauth_tok, "oauth_bot_identity", conn


def github_config_report() -> dict:
    """Presence-only report (never returns secret values)."""
    missing: list[str] = []
    if not github_client_id():
        missing.append("GITHUB_CLIENT_ID")
    if not github_client_secret():
        missing.append("GITHUB_CLIENT_SECRET")
    if not github_redirect_uri():
        missing.append("GITHUB_REDIRECT_URI")
    return {
        "configured": not missing,
        "missing": missing,
        "env_file_found": github_env_file_found(),
    }


def require_github_configured() -> None:
    if not github_configured():
        raise HTTPException(status_code=503, detail="GitHub integration is not configured on this server.")


def active_connection(db: Session, user: Any) -> GitHubConnView | None:
    return get_active_github_connection(db, user.id)


def resolve_repo_owner_user(db: Session, actor: Any, project: Any) -> Any:
    """Resolve the GitHub credential holder for a linked project (project owner first)."""
    owner_id = getattr(project, "owner_user_id", None)
    if owner_id and owner_id != getattr(actor, "id", None):
        owner = get_user_by_id(db, owner_id)
        if owner is not None:
            return owner
    return actor


def _try_refresh_token(db: Session, conn: GitHubConnView) -> str | None:
    """Automatically exchange a GitHub App refresh_token for a fresh access_token."""
    if not conn.refresh_token_encrypted:
        return None
    try:
        refresh_tok = decrypt_secret(conn.refresh_token_encrypted)
    except ValueError:
        return None
    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(
                GITHUB_TOKEN_URL,
                headers={"Accept": "application/json"},
                data={
                    "client_id": github_client_id(),
                    "client_secret": github_client_secret(),
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_tok,
                },
            )
        if resp.status_code != 200:
            return None
        data = resp.json()
        new_access = data.get("access_token")
        if not new_access:
            return None
        expires_in = data.get("expires_in")
        next_exp = (
            utcnow() + timedelta(seconds=int(expires_in))
            if isinstance(expires_in, (int, float)) and expires_in > 0
            else None
        )
        mark_github_connection_flags(
            db,
            conn.user_id,
            token_encrypted=encrypt_secret(new_access),
            refresh_token_encrypted=encrypt_secret(data["refresh_token"]) if data.get("refresh_token") else None,
            token_expires_at=next_exp,
            needs_reauth=False,
            reason="github_token_refreshed",
            commit=True,
        )
        return new_access
    except Exception:
        return None


def _is_token_expiring(conn: GitHubConnView, margin_seconds: int = 120) -> bool:
    if not conn.token_expires_at:
        return False
    return ensure_utc(conn.token_expires_at) <= utcnow() + timedelta(seconds=margin_seconds)


def connection_status(db: Session, user: Any) -> dict:
    report = github_config_report()
    conn = active_connection(db, user)
    if conn and _is_token_expiring(conn, margin_seconds=300):
        _try_refresh_token(db, conn)
        conn = active_connection(db, user)
    # Self-heal stale needs_reauth (false positives or recovered tokens).
    if conn and conn.needs_reauth:
        if _try_refresh_token(db, conn):
            conn = active_connection(db, user)
        else:
            try:
                token = decrypt_secret(conn.token_encrypted)
                with httpx.Client(timeout=10.0) as client:
                    resp = client.get(f"{GITHUB_API}/user", headers=_github_headers(token))
                if resp.status_code == 200:
                    conn = mark_github_connection_flags(
                        db, conn.user_id, needs_reauth=False, reason="github_reauth_healed", commit=True
                    )
            except ValueError:
                logging.getLogger(__name__).debug("GitHub token decrypt skipped during self-heal")
            except Exception as exc:
                logging.getLogger(__name__).debug("GitHub reauth probe failed: %s", exc)
    return {
        "configured": report["configured"],
        "missing": report["missing"],
        "env_file_found": report["env_file_found"],
        "connected": bool(conn),
        "needs_reauth": bool(conn.needs_reauth) if conn else False,
        "github_login": conn.github_login if conn else None,
        "avatar_url": conn.avatar_url if conn else None,
        "scopes": conn.scopes if conn else None,
        "connected_at": conn.connected_at if conn else None,
        "autofix_app": github_app_status(),
    }


def mark_needs_reauth(db: Session, conn: GitHubConnView | None) -> None:
    if not conn:
        return
    mark_github_connection_flags(db, conn.user_id, needs_reauth=True, reason="github_needs_reauth", commit=True)


def begin_oauth(user: Any) -> str:
    require_github_configured()
    state = secrets.token_urlsafe(32)
    _oauth_states[state] = user.id
    params = {
        "client_id": github_client_id(),
        "redirect_uri": github_redirect_uri(),
        "scope": "read:user repo",
        "state": state,
        "allow_signup": "false",
        "prompt": "select_account",
    }
    return f"{GITHUB_AUTHORIZE_URL}?{urlencode(params)}"


def _consume_state(state: str) -> str:
    user_id = _oauth_states.pop(state, None)
    if not user_id:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state.")
    return user_id


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "VERITAS-Infosec",
    }


def complete_oauth(db: Session, *, code: str, state: str) -> GitHubConnView:
    require_github_configured()
    user_id = _consume_state(state)
    with httpx.Client(timeout=20.0) as client:
        token_resp = client.post(
            GITHUB_TOKEN_URL,
            headers={"Accept": "application/json"},
            data={
                "client_id": github_client_id(),
                "client_secret": github_client_secret(),
                "code": code,
                "redirect_uri": github_redirect_uri(),
            },
        )
        token_resp.raise_for_status()
        token_data = token_resp.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise HTTPException(status_code=400, detail="GitHub did not return an access token.")
        refresh_token = token_data.get("refresh_token")
        expires_in = token_data.get("expires_in")
        expires_at = (
            utcnow() + timedelta(seconds=int(expires_in))
            if isinstance(expires_in, (int, float)) and expires_in > 0
            else None
        )
        scopes = token_data.get("scope") or ""
        user_resp = client.get(f"{GITHUB_API}/user", headers=_github_headers(access_token))
        user_resp.raise_for_status()
        gh_user = user_resp.json()

    conn = upsert_github_connection(
        db,
        user_id,
        github_user_id=int(gh_user["id"]),
        github_login=gh_user["login"],
        avatar_url=gh_user.get("avatar_url"),
        token_encrypted=encrypt_secret(access_token),
        refresh_token_encrypted=encrypt_secret(refresh_token) if refresh_token else None,
        token_expires_at=expires_at,
        scopes=scopes,
        needs_reauth=False,
        is_revoked=False,
        reason="github_connected",
        commit=True,
    )
    assert conn is not None
    return conn


def disconnect(db: Session, user: Any) -> None:
    conn = active_connection(db, user)
    if not conn:
        return
    mark_github_connection_flags(
        db,
        user.id,
        token_encrypted=encrypt_secret(secrets.token_urlsafe(16)),
        is_revoked=True,
        reason="github_disconnected",
        commit=True,
    )


def _raise_github_auth(db: Session, conn: GitHubConnView) -> None:
    mark_needs_reauth(db, conn)
    raise HTTPException(status_code=400, detail="GitHub authorization expired. Reconnect GitHub.")


def _raise_github_forbidden() -> None:
    """403 is often rate-limit / temporary — do not mark needs_reauth."""
    raise HTTPException(
        status_code=429,
        detail="GitHub temporarily denied this request (rate limit or access). Try again shortly.",
    )


def _note_github_ok(db: Session, conn: GitHubConnView) -> None:
    if conn.needs_reauth:
        mark_github_connection_flags(
            db, conn.user_id, needs_reauth=False, reason="github_api_recovered", commit=True
        )


def _handle_github_http(db: Session, conn: GitHubConnView, resp: httpx.Response) -> None:
    if resp.status_code == 401:
        _raise_github_auth(db, conn)
    if resp.status_code == 403:
        _raise_github_forbidden()


def _access_token(db: Session, user: Any) -> tuple[GitHubConnView, str]:
    conn = active_connection(db, user)
    if not conn:
        raise HTTPException(status_code=400, detail="Connect GitHub before listing repositories.")
    if _is_token_expiring(conn, margin_seconds=120):
        refreshed = _try_refresh_token(db, conn)
        if refreshed:
            return conn, refreshed
    # Do not hard-block on needs_reauth: false positives (403) used to set the flag.
    # Real failures still re-set it on HTTP 401.
    try:
        token = decrypt_secret(conn.token_encrypted)
    except ValueError as exc:
        mark_needs_reauth(db, conn)
        raise HTTPException(status_code=400, detail="GitHub connection is invalid. Reconnect GitHub.") from exc
    return conn, token


def list_owned_repos(db: Session, user: Any, *, page: int = 1, per_page: int = 30) -> list[dict[str, Any]]:
    conn, token = _access_token(db, user)
    page = max(page, 1)
    per_page = min(max(per_page, 1), 100)
    with httpx.Client(timeout=20.0) as client:
        resp = client.get(
            f"{GITHUB_API}/user/repos",
            headers=_github_headers(token),
            params={
                "affiliation": "owner",
                "visibility": "all",
                "sort": "updated",
                "per_page": per_page,
                "page": page,
            },
        )
        if resp.status_code == 401:
            _raise_github_auth(db, conn)
        if resp.status_code == 403:
            _raise_github_forbidden()
        resp.raise_for_status()
        repos = resp.json()
    _note_github_ok(db, conn)

    owned: list[dict[str, Any]] = []
    for repo in repos:
        owner = repo.get("owner") or {}
        if int(owner.get("id") or 0) != conn.github_user_id:
            continue
        if (owner.get("login") or "").lower() != conn.github_login.lower():
            continue
        owned.append(
            {
                "id": repo["id"],
                "full_name": repo["full_name"],
                "name": repo["name"],
                "private": repo.get("private", False),
                "default_branch": repo.get("default_branch"),
                "html_url": repo.get("html_url"),
                "description": repo.get("description") or "",
                "updated_at": repo.get("pushed_at") or repo.get("updated_at"),
            }
        )
    return owned


def verify_owned_repo(db: Session, user: Any, github_repo_id: int) -> dict[str, Any]:
    """Server-side re-check: fetch repo by id and require owner == connected GitHub user."""
    conn, token = _access_token(db, user)
    with httpx.Client(timeout=20.0) as client:
        resp = client.get(f"{GITHUB_API}/repositories/{int(github_repo_id)}", headers=_github_headers(token))
        if resp.status_code == 404:
            raise HTTPException(status_code=400, detail="Repository not found or not accessible.")
        if resp.status_code == 401:
            _raise_github_auth(db, conn)
        if resp.status_code == 403:
            _raise_github_forbidden()
        resp.raise_for_status()
        repo = resp.json()
    _note_github_ok(db, conn)

    owner = repo.get("owner") or {}
    owner_id = int(owner.get("id") or 0)
    owner_login = (owner.get("login") or "").lower()
    if owner_id != conn.github_user_id or owner_login != conn.github_login.lower():
        raise HTTPException(
            status_code=400,
            detail="Only repositories owned by your connected GitHub account can be linked.",
        )
    return {
        "id": repo["id"],
        "full_name": repo["full_name"],
        "name": repo.get("name"),
        "private": repo.get("private", False),
        "default_branch": repo.get("default_branch"),
        "html_url": repo.get("html_url"),
        "description": repo.get("description") or "",
    }


def list_repo_refs(db: Session, user: Any, full_name: str) -> dict[str, Any]:
    """List branches and tags for owner/repo (capped)."""
    conn, token = _access_token(db, user)
    owner_repo = (full_name or "").strip()
    if "/" not in owner_repo:
        raise HTTPException(status_code=400, detail="Invalid repository name.")
    branches: list[dict[str, str]] = []
    tags: list[dict[str, str]] = []
    with httpx.Client(timeout=20.0) as client:
        for kind, dest in (("branches", branches), ("tags", tags)):
            page = 1
            while page <= 3 and len(dest) < 100:
                resp = client.get(
                    f"{GITHUB_API}/repos/{owner_repo}/{kind}",
                    headers=_github_headers(token),
                    params={"per_page": 100, "page": page},
                )
                if resp.status_code == 401:
                    _raise_github_auth(db, conn)
                if resp.status_code == 403:
                    _raise_github_forbidden()
                if resp.status_code == 404:
                    raise HTTPException(status_code=400, detail="Repository not found or not accessible.")
                resp.raise_for_status()
                rows = resp.json() or []
                if not rows:
                    break
                for row in rows:
                    name = row.get("name")
                    if name:
                        dest.append({"name": name, "type": "branch" if kind == "branches" else "tag"})
                if len(rows) < 100:
                    break
                page += 1
    _note_github_ok(db, conn)
    return {"branches": branches[:100], "tags": tags[:100], "default": None}


def create_repo_push_webhook(
    db: Session,
    user: Any,
    *,
    full_name: str,
    secret: str,
    webhook_url: str,
) -> int:
    """Create a GitHub push webhook; returns hook id."""
    conn, token = _access_token(db, user)
    owner_repo = (full_name or "").strip()
    if "/" not in owner_repo:
        raise HTTPException(status_code=400, detail="Invalid repository name.")
    payload = {
        "name": "web",
        "active": True,
        "events": ["push"],
        "config": {
            "url": webhook_url,
            "content_type": "json",
            "secret": secret,
            "insecure_ssl": "0",
        },
    }
    with httpx.Client(timeout=20.0) as client:
        resp = client.post(
            f"{GITHUB_API}/repos/{owner_repo}/hooks",
            headers=_github_headers(token),
            json=payload,
        )
        if resp.status_code == 401:
            _raise_github_auth(db, conn)
        if resp.status_code == 403:
            _raise_github_forbidden()
        if resp.status_code == 422:
            # Hook may already exist for this URL — try to find and reuse.
            listed = client.get(
                f"{GITHUB_API}/repos/{owner_repo}/hooks",
                headers=_github_headers(token),
                params={"per_page": 100},
            )
            if listed.status_code == 200:
                for hook in listed.json() or []:
                    cfg = hook.get("config") or {}
                    if (cfg.get("url") or "").rstrip("/") == webhook_url.rstrip("/"):
                        # Update secret/events
                        patch = client.patch(
                            f"{GITHUB_API}/repos/{owner_repo}/hooks/{hook['id']}",
                            headers=_github_headers(token),
                            json=payload,
                        )
                        if patch.status_code < 300:
                            _note_github_ok(db, conn)
                            return int(hook["id"])
            raise HTTPException(status_code=400, detail="Could not create GitHub webhook (validation failed).")
        resp.raise_for_status()
        data = resp.json()
    _note_github_ok(db, conn)
    return int(data["id"])


def delete_repo_webhook(
    db: Session,
    user: Any,
    *,
    full_name: str,
    hook_id: int,
) -> None:
    conn, token = _access_token(db, user)
    owner_repo = (full_name or "").strip()
    if "/" not in owner_repo or not hook_id:
        return
    with httpx.Client(timeout=20.0) as client:
        resp = client.delete(
            f"{GITHUB_API}/repos/{owner_repo}/hooks/{int(hook_id)}",
            headers=_github_headers(token),
        )
        if resp.status_code == 401:
            _raise_github_auth(db, conn)
        if resp.status_code in {404, 204}:
            _note_github_ok(db, conn)
            return
        if resp.status_code == 403:
            # Best-effort delete; don't flip reauth for temporary 403
            return
        if resp.status_code >= 400:
            return
    _note_github_ok(db, conn)


def _sanitize_repo_file_path(raw_path: str) -> str:
    cleaned = (raw_path or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned or "://" in cleaned or ".." in cleaned.split("/"):
        raise HTTPException(status_code=400, detail="Invalid repository file path.")
    return cleaned


def _parse_owner_repo(full_name: str) -> tuple[str, str, str]:
    owner_repo = (full_name or "").strip().strip("/")
    parts = [p for p in owner_repo.split("/") if p]
    if len(parts) != 2:
        raise HTTPException(status_code=400, detail="Invalid GitHub repository name.")
    return parts[0], parts[1], f"{parts[0]}/{parts[1]}"


def get_repo_file_content(
    db: Session,
    user: Any,
    *,
    full_name: str,
    path: str,
    ref: str | None = None,
) -> dict[str, Any] | None:
    """Fetch a repository file via GitHub Contents API; returns None if missing or non-file."""
    conn, token = _access_token(db, user)
    _, _, owner_repo = _parse_owner_repo(full_name)
    clean_path = _sanitize_repo_file_path(path)
    quoted_path = quote(clean_path, safe="/")
    params = {"ref": ref.strip()} if ref and ref.strip() else None

    with httpx.Client(timeout=20.0) as client:
        resp = client.get(
            f"{GITHUB_API}/repos/{owner_repo}/contents/{quoted_path}",
            headers=_github_headers(token),
            params=params,
        )
        if resp.status_code == 401:
            _raise_github_auth(db, conn)
        if resp.status_code == 403:
            _raise_github_forbidden()
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()

    _note_github_ok(db, conn)
    if not isinstance(data, dict) or data.get("type") != "file":
        return None
    raw_content = data.get("content") or ""
    encoding = (data.get("encoding") or "").lower()
    if encoding == "base64":
        try:
            text = base64.b64decode(raw_content).decode("utf-8", errors="replace")
        except Exception:
            text = ""
    else:
        text = str(raw_content)
    return {
        "path": clean_path,
        "sha": data.get("sha"),
        "content": text,
    }


def _verify_pr_repo_access(
    client: httpx.Client,
    db: Session,
    conn: GitHubConnView,
    token: str,
    *,
    owner_repo: str,
    verify_owner_repo_id: int | None = None,
) -> dict[str, Any]:
    url = (
        f"{GITHUB_API}/repositories/{int(verify_owner_repo_id)}"
        if verify_owner_repo_id
        else f"{GITHUB_API}/repos/{owner_repo}"
    )
    resp = client.get(url, headers=_github_headers(token))
    if resp.status_code == 401:
        _raise_github_auth(db, conn)
    if resp.status_code == 403:
        _raise_github_forbidden()
    if resp.status_code == 404:
        raise HTTPException(status_code=400, detail="Linked GitHub repository was not found or is not accessible.")
    resp.raise_for_status()
    repo = resp.json()

    if verify_owner_repo_id and (repo.get("full_name") or "").lower() != owner_repo.lower():
        raise HTTPException(status_code=400, detail="Project GitHub repository mismatch.")

    owner = repo.get("owner") or {}
    owner_id = int(owner.get("id") or 0)
    perms = repo.get("permissions") or {}
    has_push = owner_id == conn.github_user_id or bool(perms.get("push") or perms.get("admin"))
    if not has_push:
        raise HTTPException(
            status_code=403,
            detail="Your connected GitHub account does not have write/push access to this repository.",
        )
    return repo


def _apply_bot_pr_metadata(
    client: httpx.Client,
    *,
    owner_repo: str,
    token: str,
    pr_number: int,
    commit_sha: str | None,
    actor_mode: str,
    labels: list[str] | None,
) -> None:
    """Attach bot labels and (when running as GitHub App `[bot]`) a verified Check Run, fail-open."""
    if labels:
        try:
            client.post(
                f"{GITHUB_API}/repos/{owner_repo}/issues/{pr_number}/labels",
                headers=_github_headers(token),
                json={"labels": [str(lb)[:50] for lb in labels[:6] if lb]},
            )
        except Exception:
            pass
    if commit_sha and actor_mode == "github_app_bot":
        try:
            client.post(
                f"{GITHUB_API}/repos/{owner_repo}/check-runs",
                headers=_github_headers(token),
                json={
                    "name": autofix_bot_name(),
                    "head_sha": commit_sha,
                    "status": "completed",
                    "conclusion": "success",
                    "output": {
                        "title": "VERITAS AutoFix patch generated",
                        "summary": "Automated security remediation prepared by veritas-autofix[bot].",
                    },
                },
            )
        except Exception:
            pass


def create_remediation_pr(
    db: Session,
    user: Any,
    *,
    full_name: str,
    base_branch: str | None = None,
    branch_name: str,
    file_path: str,
    file_content: str,
    file_sha: str | None = None,
    commit_message: str,
    pr_title: str,
    pr_body: str,
    verify_owner_repo_id: int | None = None,
    as_bot: bool = False,
    labels: list[str] | None = None,
) -> dict[str, Any]:
    """Create a remediation branch, commit file changes, and open a GitHub Pull Request."""
    owner_login, _, owner_repo = _parse_owner_repo(full_name)
    if as_bot:
        token, actor_mode, conn = resolve_bot_token(db, user, full_name=owner_repo)
    else:
        conn, token = _access_token(db, user)
        actor_mode = "oauth_bot_identity"
    clean_path = _sanitize_repo_file_path(file_path)
    quoted_path = quote(clean_path, safe="/")
    desired_branch = (branch_name or "").strip().strip("/")
    if not desired_branch or ".." in desired_branch:
        raise HTTPException(status_code=400, detail="Invalid remediation branch name.")

    def _auth_fail():
        if conn is not None:
            _raise_github_auth(db, conn)
        raise HTTPException(status_code=401, detail="GitHub bot installation token rejected by GitHub.")

    def _mark_ok():
        if conn is not None:
            _note_github_ok(db, conn)

    app_status = github_app_status()
    fallback_install_url = (
        app_status["install_url"] if actor_mode == "oauth_bot_identity" and app_status.get("install_url") else None
    )

    with httpx.Client(timeout=25.0) as client:
        if conn is not None:
            repo = _verify_pr_repo_access(
                client,
                db,
                conn,
                token,
                owner_repo=owner_repo,
                verify_owner_repo_id=verify_owner_repo_id,
            )
        else:
            repo_resp = client.get(f"{GITHUB_API}/repos/{owner_repo}", headers=_github_headers(token))
            if repo_resp.status_code == 401:
                _auth_fail()
            if repo_resp.status_code == 403:
                _raise_github_forbidden()
            repo_resp.raise_for_status()
            repo = repo_resp.json()
        default_branch = (repo.get("default_branch") or "main").strip()
        target_base = (base_branch or default_branch).strip()

        # Check if an open PR already exists for the deterministic finding branch.
        existing_pulls = client.get(
            f"{GITHUB_API}/repos/{owner_repo}/pulls",
            headers=_github_headers(token),
            params={"head": f"{owner_login}:{desired_branch}", "state": "open", "per_page": 5},
        )
        if existing_pulls.status_code == 200:
            pulls_list = existing_pulls.json() or []
            if pulls_list:
                existing = pulls_list[0]
                _mark_ok()
                return {
                    "pr_url": existing["html_url"],
                    "pr_number": int(existing["number"]),
                    "pr_state": existing.get("state") or "open",
                    "branch_name": (existing.get("head") or {}).get("ref") or desired_branch,
                    "base_branch": (existing.get("base") or {}).get("ref") or target_base,
                    "commit_sha": (existing.get("head") or {}).get("sha"),
                    "reused_existing": True,
                    "actor_mode": actor_mode,
                }

        # Resolve base branch SHA (fallback to default branch if ref is missing or not a branch).
        ref_resp = client.get(
            f"{GITHUB_API}/repos/{owner_repo}/git/ref/heads/{quote(target_base, safe='/')}",
            headers=_github_headers(token),
        )
        if ref_resp.status_code == 404 and target_base != default_branch:
            target_base = default_branch
            ref_resp = client.get(
                f"{GITHUB_API}/repos/{owner_repo}/git/ref/heads/{quote(target_base, safe='/')}",
                headers=_github_headers(token),
            )
        if ref_resp.status_code == 401:
            _auth_fail()
        if ref_resp.status_code == 403:
            _raise_github_forbidden()
        if ref_resp.status_code == 404:
            raise HTTPException(status_code=400, detail=f"Base branch '{target_base}' was not found on GitHub.")
        ref_resp.raise_for_status()
        base_sha = ((ref_resp.json() or {}).get("object") or {}).get("sha")
        if not base_sha:
            raise HTTPException(status_code=400, detail="Could not resolve base branch HEAD commit on GitHub.")

        # Create branch; if it already exists on remote without an open PR, pick a unique suffix.
        active_branch = desired_branch
        ref_create = client.post(
            f"{GITHUB_API}/repos/{owner_repo}/git/refs",
            headers=_github_headers(token),
            json={"ref": f"refs/heads/{active_branch}", "sha": base_sha},
        )
        if ref_create.status_code == 422:
            active_branch = f"{desired_branch}-{secrets.token_hex(2)}"
            ref_create = client.post(
                f"{GITHUB_API}/repos/{owner_repo}/git/refs",
                headers=_github_headers(token),
                json={"ref": f"refs/heads/{active_branch}", "sha": base_sha},
            )
        if ref_create.status_code == 401:
            _auth_fail()
        if ref_create.status_code == 403:
            _raise_github_forbidden()
        if ref_create.status_code >= 400:
            raise HTTPException(
                status_code=400,
                detail=f"GitHub rejected creating branch '{active_branch}' (HTTP {ref_create.status_code}).",
            )

        # Look up existing blob SHA on active_branch when updating an existing file without caller-supplied SHA.
        commit_sha_target = file_sha
        if not commit_sha_target:
            existing_file = client.get(
                f"{GITHUB_API}/repos/{owner_repo}/contents/{quoted_path}",
                headers=_github_headers(token),
                params={"ref": active_branch},
            )
            if existing_file.status_code == 200 and isinstance(existing_file.json(), dict):
                commit_sha_target = existing_file.json().get("sha")

        put_payload: dict[str, Any] = {
            "message": (commit_message or f"fix(security): {pr_title}")[:256],
            "content": base64.b64encode((file_content or "").encode("utf-8")).decode("ascii"),
            "branch": active_branch,
        }
        if as_bot and actor_mode == "oauth_bot_identity":
            put_payload["author"] = {
                "name": autofix_bot_name(),
                "email": autofix_bot_email(),
            }
        if commit_sha_target:
            put_payload["sha"] = commit_sha_target

        put_resp = client.put(
            f"{GITHUB_API}/repos/{owner_repo}/contents/{quoted_path}",
            headers=_github_headers(token),
            json=put_payload,
        )
        if put_resp.status_code == 401:
            _auth_fail()
        if put_resp.status_code == 403:
            _raise_github_forbidden()
        if put_resp.status_code >= 400:
            raise HTTPException(
                status_code=400,
                detail=f"GitHub rejected committing patch to '{clean_path}' (HTTP {put_resp.status_code}).",
            )
        commit_sha = ((put_resp.json() or {}).get("commit") or {}).get("sha")

        pr_resp = client.post(
            f"{GITHUB_API}/repos/{owner_repo}/pulls",
            headers=_github_headers(token),
            json={
                "title": (pr_title or "VERITAS Security Remediation")[:256],
                "head": active_branch,
                "base": target_base,
                "body": pr_body or "",
            },
        )
        if pr_resp.status_code == 401:
            _auth_fail()
        if pr_resp.status_code == 403:
            _raise_github_forbidden()
        if pr_resp.status_code == 422:
            # Check if a PR already exists for active_branch before surfacing validation error.
            fallback_pulls = client.get(
                f"{GITHUB_API}/repos/{owner_repo}/pulls",
                headers=_github_headers(token),
                params={"head": f"{owner_login}:{active_branch}", "state": "open", "per_page": 5},
            )
            if fallback_pulls.status_code == 200 and fallback_pulls.json():
                existing = fallback_pulls.json()[0]
                _mark_ok()
                return {
                    "pr_url": existing["html_url"],
                    "pr_number": int(existing["number"]),
                    "pr_state": existing.get("state") or "open",
                    "branch_name": active_branch,
                    "base_branch": target_base,
                    "commit_sha": commit_sha,
                    "reused_existing": True,
                    "actor_mode": actor_mode,
                    "install_url": fallback_install_url,
                }
            gh_msg = (pr_resp.json() or {}).get("message") or "validation failed"
            raise HTTPException(status_code=400, detail=f"GitHub could not open Pull Request: {gh_msg}.")
        pr_resp.raise_for_status()
        pr_data = pr_resp.json()
        pr_num = int(pr_data["number"])

        _apply_bot_pr_metadata(
            client,
            owner_repo=owner_repo,
            token=token,
            pr_number=pr_num,
            commit_sha=commit_sha,
            actor_mode=actor_mode,
            labels=labels,
        )

    _mark_ok()
    return {
        "pr_url": pr_data["html_url"],
        "pr_number": pr_num,
        "pr_state": pr_data.get("state") or "open",
        "branch_name": active_branch,
        "base_branch": target_base,
        "commit_sha": commit_sha,
        "reused_existing": False,
        "actor_mode": actor_mode,
        "install_url": fallback_install_url,
    }

