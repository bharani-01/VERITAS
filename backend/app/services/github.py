from __future__ import annotations

import base64
from datetime import timedelta
import logging
import secrets
from typing import Any
from urllib.parse import quote, urlencode

import httpx
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import (
    github_client_id,
    github_client_secret,
    github_env_file_found,
    github_redirect_uri,
)
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.time import ensure_utc, utcnow
from app.models import GitHubConnection, User

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API = "https://api.github.com"

# Ephemeral OAuth state (process-local). Fine for single-process Phase 2; replace with Redis later if needed.
_oauth_states: dict[str, str] = {}


def github_configured() -> bool:
    return bool(github_client_id() and github_client_secret() and github_redirect_uri())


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


def active_connection(db: Session, user: User) -> GitHubConnection | None:
    conn = db.scalar(
        select(GitHubConnection).where(
            GitHubConnection.user_id == user.id,
            GitHubConnection.revoked_at.is_(None),
        )
    )
    return conn


def resolve_repo_owner_user(db: Session, actor: User, project: Any) -> User:
    """Resolve the GitHub credential holder for a linked project (project owner first)."""
    owner_id = getattr(project, "owner_user_id", None)
    if owner_id and owner_id != getattr(actor, "id", None):
        owner = db.get(User, owner_id)
        if owner is not None:
            return owner
    return actor


def _try_refresh_token(db: Session, conn: GitHubConnection) -> str | None:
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
        conn.token_encrypted = encrypt_secret(new_access)
        if data.get("refresh_token"):
            conn.refresh_token_encrypted = encrypt_secret(data["refresh_token"])
        expires_in = data.get("expires_in")
        if isinstance(expires_in, (int, float)) and expires_in > 0:
            conn.token_expires_at = utcnow() + timedelta(seconds=int(expires_in))
        conn.needs_reauth = False
        db.add(conn)
        db.commit()
        db.refresh(conn)
        return new_access
    except Exception:
        return None


def _is_token_expiring(conn: GitHubConnection, margin_seconds: int = 120) -> bool:
    if not conn.token_expires_at:
        return False
    return ensure_utc(conn.token_expires_at) <= utcnow() + timedelta(seconds=margin_seconds)


def connection_status(db: Session, user: User) -> dict:
    report = github_config_report()
    conn = active_connection(db, user)
    if conn and _is_token_expiring(conn, margin_seconds=300):
        _try_refresh_token(db, conn)
    # Self-heal stale needs_reauth (false positives or recovered tokens).
    if conn and conn.needs_reauth:
        if not _try_refresh_token(db, conn):
            try:
                token = decrypt_secret(conn.token_encrypted)
                with httpx.Client(timeout=10.0) as client:
                    resp = client.get(f"{GITHUB_API}/user", headers=_github_headers(token))
                if resp.status_code == 200:
                    conn.needs_reauth = False
                    db.add(conn)
                    db.commit()
                    db.refresh(conn)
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
    }


def mark_needs_reauth(db: Session, conn: GitHubConnection | None) -> None:
    if not conn:
        return
    conn.needs_reauth = True
    db.add(conn)
    db.commit()


def begin_oauth(user: User) -> str:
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


def complete_oauth(db: Session, *, code: str, state: str) -> GitHubConnection:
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

    existing = db.scalar(select(GitHubConnection).where(GitHubConnection.user_id == user_id))
    if existing:
        existing.github_user_id = int(gh_user["id"])
        existing.github_login = gh_user["login"]
        existing.avatar_url = gh_user.get("avatar_url")
        existing.token_encrypted = encrypt_secret(access_token)
        existing.refresh_token_encrypted = encrypt_secret(refresh_token) if refresh_token else None
        existing.token_expires_at = expires_at
        existing.scopes = scopes
        existing.connected_at = utcnow()
        existing.revoked_at = None
        existing.needs_reauth = False
        conn = existing
    else:
        conn = GitHubConnection(
            user_id=user_id,
            github_user_id=int(gh_user["id"]),
            github_login=gh_user["login"],
            avatar_url=gh_user.get("avatar_url"),
            token_encrypted=encrypt_secret(access_token),
            refresh_token_encrypted=encrypt_secret(refresh_token) if refresh_token else None,
            token_expires_at=expires_at,
            scopes=scopes,
            needs_reauth=False,
        )
        db.add(conn)
    db.commit()
    db.refresh(conn)
    return conn


def disconnect(db: Session, user: User) -> None:
    conn = active_connection(db, user)
    if not conn:
        return
    conn.revoked_at = utcnow()
    conn.token_encrypted = encrypt_secret(secrets.token_urlsafe(16))
    db.add(conn)
    db.commit()


def _raise_github_auth(db: Session, conn: GitHubConnection) -> None:
    mark_needs_reauth(db, conn)
    raise HTTPException(status_code=400, detail="GitHub authorization expired. Reconnect GitHub.")


def _raise_github_forbidden() -> None:
    """403 is often rate-limit / temporary — do not mark needs_reauth."""
    raise HTTPException(
        status_code=429,
        detail="GitHub temporarily denied this request (rate limit or access). Try again shortly.",
    )


def _note_github_ok(db: Session, conn: GitHubConnection) -> None:
    if conn.needs_reauth:
        conn.needs_reauth = False
        db.add(conn)
        db.commit()


def _handle_github_http(db: Session, conn: GitHubConnection, resp: httpx.Response) -> None:
    if resp.status_code == 401:
        _raise_github_auth(db, conn)
    if resp.status_code == 403:
        _raise_github_forbidden()


def _access_token(db: Session, user: User) -> tuple[GitHubConnection, str]:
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


def list_owned_repos(db: Session, user: User, *, page: int = 1, per_page: int = 30) -> list[dict[str, Any]]:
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


def verify_owned_repo(db: Session, user: User, github_repo_id: int) -> dict[str, Any]:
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


def list_repo_refs(db: Session, user: User, full_name: str) -> dict[str, Any]:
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
    user: User,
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
    user: User,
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
    user: User,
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
    conn: GitHubConnection,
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


def create_remediation_pr(
    db: Session,
    user: User,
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
) -> dict[str, Any]:
    """Create a remediation branch, commit file changes, and open a GitHub Pull Request."""
    conn, token = _access_token(db, user)
    owner_login, _, owner_repo = _parse_owner_repo(full_name)
    clean_path = _sanitize_repo_file_path(file_path)
    quoted_path = quote(clean_path, safe="/")
    desired_branch = (branch_name or "").strip().strip("/")
    if not desired_branch or ".." in desired_branch:
        raise HTTPException(status_code=400, detail="Invalid remediation branch name.")

    with httpx.Client(timeout=25.0) as client:
        repo = _verify_pr_repo_access(
            client,
            db,
            conn,
            token,
            owner_repo=owner_repo,
            verify_owner_repo_id=verify_owner_repo_id,
        )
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
                _note_github_ok(db, conn)
                return {
                    "pr_url": existing["html_url"],
                    "pr_number": int(existing["number"]),
                    "pr_state": existing.get("state") or "open",
                    "branch_name": (existing.get("head") or {}).get("ref") or desired_branch,
                    "base_branch": (existing.get("base") or {}).get("ref") or target_base,
                    "commit_sha": (existing.get("head") or {}).get("sha"),
                    "reused_existing": True,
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
            _raise_github_auth(db, conn)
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
            _raise_github_auth(db, conn)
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
        if commit_sha_target:
            put_payload["sha"] = commit_sha_target

        put_resp = client.put(
            f"{GITHUB_API}/repos/{owner_repo}/contents/{quoted_path}",
            headers=_github_headers(token),
            json=put_payload,
        )
        if put_resp.status_code == 401:
            _raise_github_auth(db, conn)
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
            _raise_github_auth(db, conn)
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
                _note_github_ok(db, conn)
                return {
                    "pr_url": existing["html_url"],
                    "pr_number": int(existing["number"]),
                    "pr_state": existing.get("state") or "open",
                    "branch_name": active_branch,
                    "base_branch": target_base,
                    "commit_sha": commit_sha,
                    "reused_existing": True,
                }
            gh_msg = (pr_resp.json() or {}).get("message") or "validation failed"
            raise HTTPException(status_code=400, detail=f"GitHub could not open Pull Request: {gh_msg}.")
        pr_resp.raise_for_status()
        pr_data = pr_resp.json()

    _note_github_ok(db, conn)
    return {
        "pr_url": pr_data["html_url"],
        "pr_number": int(pr_data["number"]),
        "pr_state": pr_data.get("state") or "open",
        "branch_name": active_branch,
        "base_branch": target_base,
        "commit_sha": commit_sha,
        "reused_existing": False,
    }

