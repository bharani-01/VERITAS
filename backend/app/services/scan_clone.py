from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import decrypt_secret
from app.core.config import scan_workdir_root
from app.models import GitHubConnection, Project, ProjectMember, User
from app.services import github as github_svc


class CloneError(RuntimeError):
    pass


_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,128}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def validate_git_ref(ref: str | None) -> str | None:
    """Validate branch/tag ref strictly so git CLI arguments can never be injected."""
    cleaned = (ref or "").strip()
    if not cleaned:
        return None
    if (
        cleaned.startswith("-")
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or cleaned.endswith(".")
        or ".." in cleaned
        or "@{" in cleaned
        or "\\" in cleaned
        or not _GIT_REF_RE.fullmatch(cleaned)
    ):
        raise CloneError("Invalid git branch or tag name.")
    return cleaned


def _git_bin() -> str:
    found = shutil.which("git")
    if found:
        return found
    for candidate in ("/usr/bin/git", "/bin/git", "/usr/local/bin/git"):
        if Path(candidate).is_file():
            return candidate
    raise CloneError("git is not installed on the scan host (apt install git).")


def prepare_workdir(scan_id: str) -> Path:
    root = Path(scan_workdir_root()) / scan_id
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _force_writable(path: Path) -> None:
    """Make cloned trees deletable (git often leaves read-only files). Owner-only modes."""
    if not path.exists():
        return
    dir_mode = stat.S_IRWXU  # owner rwx only — private temp workdir
    file_mode = stat.S_IRUSR | stat.S_IWUSR  # owner rw only
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            target = Path(root) / name
            try:
                os.chmod(target, dir_mode if target.is_dir() else file_mode)
            except OSError:
                pass
    try:
        os.chmod(path, dir_mode)
    except OSError:
        pass


def cleanup_workdir(path: Path | None) -> None:
    """Delete the scan workspace (cloned repo + temp files) after the scan finishes."""
    if not path:
        return
    target = Path(path)
    if not target.exists():
        return
    _force_writable(target)
    shutil.rmtree(target, ignore_errors=True)
    if target.exists():
        # Last resort: delete nested repo first, then parent.
        repo = target / "repo"
        if repo.exists():
            _force_writable(repo)
            shutil.rmtree(repo, ignore_errors=True)
        _force_writable(target)
        shutil.rmtree(target, ignore_errors=True)


def purge_all_scan_workdirs() -> None:
    """Remove every leftover veritas-scans/* directory (orphans after crashes)."""
    root = Path(scan_workdir_root())
    if not root.is_dir():
        return
    for child in root.iterdir():
        cleanup_workdir(child)


def read_git_version(repo_path: Path) -> dict:
    """Capture HEAD commit identity and a short recent history (version trail)."""
    git = _git_bin()
    meta: dict = {"commit_sha": None, "commit_short": None, "commit_message": None, "commit_author": None, "history": []}
    try:
        sha = subprocess.run(
            [git, "-C", str(repo_path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if sha.returncode == 0:
            full = (sha.stdout or "").strip()
            meta["commit_sha"] = full
            meta["commit_short"] = full[:7] if full else None
        subject = subprocess.run(
            [git, "-C", str(repo_path), "log", "-1", "--pretty=format:%s"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if subject.returncode == 0:
            meta["commit_message"] = (subject.stdout or "").strip()[:512] or None
        author = subprocess.run(
            [git, "-C", str(repo_path), "log", "-1", "--pretty=format:%an <%ae>"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if author.returncode == 0:
            meta["commit_author"] = (author.stdout or "").strip()[:256] or None
        hist = subprocess.run(
            [git, "-C", str(repo_path), "log", "-n", "8", "--pretty=format:%H|%h|%s|%an|%ci"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if hist.returncode == 0:
            rows = []
            for line in (hist.stdout or "").splitlines():
                parts = line.split("|", 4)
                if len(parts) == 5:
                    rows.append(
                        {
                            "sha": parts[0],
                            "short": parts[1],
                            "message": parts[2][:200],
                            "author": parts[3][:120],
                            "date": parts[4],
                        }
                    )
            meta["history"] = rows
    except Exception as exc:
        logging.getLogger(__name__).debug("Git version metadata extraction skipped: %s", exc)
    return meta


def clone_project_repo(
    db: Session,
    user: User,
    project: Project,
    workdir: Path,
    ref: str | None = None,
    commit_sha: str | None = None,
) -> tuple[str, dict]:
    if not project.github_repo_full_name or project.github_repo_id is None:
        raise CloneError("Project has no linked GitHub repository.")

    # TOCTOU re-check: ensure acting collaborator still holds active scan permission.
    if user.id != project.owner_user_id:
        member = db.scalar(
            select(ProjectMember).where(
                ProjectMember.project_id == project.id,
                ProjectMember.user_id == user.id,
                ProjectMember.invite_status == "accepted",
            )
        )
        if not member:
            raise CloneError("Your access to this project was revoked before the scan started.")
        if member.role == "auditor":
            raise CloneError("Auditor role has read-only access.")
        if member.role == "developer" and not bool(getattr(project, "allow_developer_scans", False)):
            raise CloneError("Developer scan permission is disabled by project governance.")

    repo_owner = github_svc.resolve_repo_owner_user(db, user, project)
    is_shared_member = repo_owner.id != user.id
    try:
        github_svc.verify_owned_repo(db, repo_owner, int(project.github_repo_id))
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, str) else "GitHub authorization failed."
        if is_shared_member and (
            "connect github" in detail.lower()
            or "only repositories owned" in detail.lower()
            or exc.status_code in {401, 403}
        ):
            raise CloneError(
                "Project owner needs to reconnect GitHub before scanning this shared repository."
            ) from exc
        raise CloneError(detail) from exc
    conn = db.scalar(
        select(GitHubConnection).where(
            GitHubConnection.user_id == repo_owner.id,
            GitHubConnection.revoked_at.is_(None),
        )
    )
    if not conn:
        raise CloneError(
            "Project owner must connect GitHub before scanning a linked repository."
            if is_shared_member
            else "Connect GitHub before scanning a linked repository."
        )
    token = decrypt_secret(conn.token_encrypted)
    branch = validate_git_ref(ref or project.github_default_branch or "main") or "main"
    url = f"https://x-access-token:{token}@github.com/{project.github_repo_full_name}.git"
    dest = workdir / "repo"
    git = _git_bin()
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "echo",
    }
    # Depth > 1 so the report can show a short version history trail.
    proc = subprocess.run(
        [git, "clone", "--depth", "12", "--single-branch", "--branch", branch, "--", url, str(dest)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=env,
    )
    if proc.returncode != 0:
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        proc = subprocess.run(
            [git, "clone", "--depth", "12", "--single-branch", "--", url, str(dest)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env=env,
        )
    if proc.returncode != 0 or not dest.exists():
        err = (proc.stderr or proc.stdout or "git clone failed")[:400].replace(token, "***")
        raise CloneError(err)
    if commit_sha:
        clean_sha = (commit_sha or "").strip()
        if not _COMMIT_SHA_RE.fullmatch(clean_sha):
            raise CloneError("Invalid commit SHA format.")
        try:
            head_sha = (
                subprocess.run(
                    [git, "-C", str(dest), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                ).stdout
                or ""
            ).strip()
            if head_sha != clean_sha:
                chk = subprocess.run(
                    [git, "-C", str(dest), "checkout", clean_sha],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if chk.returncode != 0:
                    subprocess.run(
                        [git, "-C", str(dest), "fetch", "--depth", "12", "origin", clean_sha],
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                        env=env,
                    )
                    subprocess.run(
                        [git, "-C", str(dest), "checkout", clean_sha],
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
        except Exception as exc:
            logging.getLogger(__name__).debug("Specific commit checkout fallback skipped: %s", exc)
    return str(dest), read_git_version(dest)


def list_changed_files(repo_path: Path, *, base_branch: str) -> list[str]:
    """Return paths changed between base_branch and HEAD (best-effort)."""
    git = _git_bin()
    base = (base_branch or "main").strip() or "main"
    try:
        # Fetch enough history for a three-dot diff when shallow.
        subprocess.run(
            [git, "-C", str(repo_path), "fetch", "--depth", "50", "origin", base],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
        proc = subprocess.run(
            [git, "-C", str(repo_path), "diff", "--name-only", f"origin/{base}...HEAD"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            proc = subprocess.run(
                [git, "-C", str(repo_path), "diff", "--name-only", f"{base}...HEAD"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        files = []
        if proc.returncode == 0 and proc.stdout:
            files = [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]
        if not files:
            p = subprocess.run(
                [git, "-C", str(repo_path), "diff", "--name-only", "HEAD~1..HEAD"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if p.returncode == 0 and p.stdout:
                files = [line.strip().replace("\\", "/") for line in p.stdout.splitlines() if line.strip()]
        return files
    except Exception:
        return []
