from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path

import httpx
import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

TEST_DB_DIR = tempfile.mkdtemp(prefix="veritas-autofix-tests-")
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{Path(TEST_DB_DIR) / 'test_autofix.db'}"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@example.com"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "StrongPass!123"
os.environ["EMAIL_DELIVERY_MODE"] = "Sink"
os.environ["TOKEN_ENCRYPTION_SECRET"] = "test-secret-for-autofix-suite"

from app.core import database as db  # noqa: E402
from app.core.crypto import encrypt_secret  # noqa: E402
from app.core.time import utcnow  # noqa: E402
from app.db.ledger_ddl import drop_v2_ledger_objects  # noqa: E402
from app.main import app  # noqa: E402
from app.services import github as github_svc  # noqa: E402
from app.services.auth import bootstrap_admin_account, ensure_schema, hash_password  # noqa: E402
from app.services.http_traffic import refresh_blocked_ip_cache  # noqa: E402
from app.services.state_history import verify_state_history_chain  # noqa: E402
from app.services.store_autofix import (  # noqa: E402
    append_project_autofix_policy,
    get_autofix_job,
    record_autofix_job,
)
from app.services.store_identity import create_user, upsert_github_connection  # noqa: E402
from app.services.store_projects import (  # noqa: E402
    append_project_repo_link,
    create_project,
    upsert_project_membership,
)
from app.services.store_scans import create_finding_occurrence, create_scan, get_finding  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_INI = REPO_ROOT / "backend" / "alembic.ini"
_ORIG_HTTPX_CLIENT = httpx.Client


def _make_active_user(email: str, password: str = "UserPass!123456") -> str:
    with db.SessionLocal() as session:
        user = create_user(
            session,
            email=email,
            password_hash=hash_password(password),
            role="user",
            status="active",
            email_verified_at=utcnow(),
            approved_at=utcnow(),
        )
        return user.id


@pytest.fixture()
def client():
    db.reload_engine(f"sqlite:///{Path(TEST_DB_DIR) / 'test_autofix.db'}")
    db.Base.metadata.drop_all(bind=db.engine)
    ensure_schema()
    with db.SessionLocal() as session:
        bootstrap_admin_account(session)
        refresh_blocked_ip_cache(session)
    with TestClient(app) as c:
        yield c


def _login(c: TestClient, email: str, password: str = "UserPass!123456"):
    resp = c.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text


def _setup_repo_with_vulns(
    owner_email: str = "bot_owner@example.com",
    *,
    repo_id: int = 7101,
    repo_full_name: str = "sec-owner/autofix-app",
    webhook_secret: str | None = None,
) -> dict[str, str]:
    owner_id = _make_active_user(owner_email)
    with db.SessionLocal() as session:
        upsert_github_connection(
            session,
            owner_id,
            github_user_id=71001,
            github_login="sec-owner",
            token_encrypted=encrypt_secret("gho_bot_test_oauth_token"),
            scopes="read:user repo",
            commit=False,
        )
        proj = create_project(
            session,
            owner_user_id=owner_id,
            name="AutoFix Demo App",
            github_repo_id=repo_id,
            github_repo_full_name=repo_full_name,
            github_default_branch="main",
        )
        if webhook_secret:
            append_project_repo_link(
                session,
                proj.id,
                actor_user_id=owner_id,
                github_repo_id=repo_id,
                github_repo_full_name=repo_full_name,
                github_default_branch="main",
                auto_scan_on_push=False,
                github_webhook_secret=encrypt_secret(webhook_secret),
                github_webhook_id=88,
                commit=False,
            )
        scan = create_scan(
            session,
            project_id=proj.id,
            created_by_user_id=owner_id,
            target=repo_full_name,
            ref="main",
            status="completed",
        )
        f1 = create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="osv",
            rule_id="CVE-2026-102268",
            vuln_family="sca",
            cwe="CWE-937",
            severity="critical",
            title="CVE-2026-102268 in requests 2.31.0",
            file_path="requirements.txt",
            line_start=2,
            cve_id="CVE-2026-102268",
            raw_payload={"package_name": "requests", "installed_version": "2.31.0", "fixed_version": "2.32.2"},
            commit=True,
        )
        return {
            "owner_id": owner_id,
            "project_id": proj.id,
            "scan_id": scan.id,
            "f1": f1.id,
        }


def _install_github_mock(
    monkeypatch,
    *,
    repo_id: int = 7101,
    repo_full_name: str = "sec-owner/autofix-app",
    bot_push_allowed: bool = True,
):
    recorded: dict[str, list] = {
        "puts": [],
        "prs": [],
        "labels": [],
        "check_runs": [],
        "install_auths": [],
        "repo_auths": [],
        "pr_auths": [],
    }
    req_txt = "fastapi>=0.115\nrequests==2.31.0\n"

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        auth = request.headers.get("authorization", "")
        if request.method == "GET" and path == f"/repositories/{repo_id}":
            return httpx.Response(
                200,
                json={
                    "id": repo_id,
                    "full_name": repo_full_name,
                    "default_branch": "main",
                    "owner": {"id": 71001, "login": repo_full_name.split("/")[0]},
                    "permissions": {"admin": True, "push": True, "pull": True},
                },
            )
        if request.method == "GET" and path == f"/repos/{repo_full_name}":
            recorded["repo_auths"].append(auth)
            return httpx.Response(
                200,
                json={
                    "id": repo_id,
                    "full_name": repo_full_name,
                    "default_branch": "main",
                    "permissions": {"admin": False, "push": bot_push_allowed, "pull": True},
                },
            )
        if request.method == "GET" and path == f"/repos/{repo_full_name}/installation":
            recorded["install_auths"].append(auth)
            return httpx.Response(200, json={"id": 777})
        if request.method == "POST" and path == "/app/installations/777/access_tokens":
            recorded["install_auths"].append(auth)
            return httpx.Response(201, json={"token": "ghs_mock_installation_token"})
        if request.method == "GET" and path == f"/repos/{repo_full_name}/pulls":
            return httpx.Response(200, json=[])
        if request.method == "GET" and path == f"/repos/{repo_full_name}/git/ref/heads/main":
            return httpx.Response(200, json={"object": {"sha": "deadbeef1234"}})
        if request.method == "POST" and path == f"/repos/{repo_full_name}/git/refs":
            return httpx.Response(201, json={"ref": json.loads(request.content)["ref"]})
        if request.method == "GET" and path == f"/repos/{repo_full_name}/contents/requirements.txt":
            raw = base64.b64encode(req_txt.encode("utf-8")).decode("ascii")
            return httpx.Response(200, json={"type": "file", "sha": "blobsha001", "encoding": "base64", "content": raw})
        if request.method == "PUT" and path.startswith(f"/repos/{repo_full_name}/contents/"):
            body = json.loads(request.content)
            decoded = base64.b64decode(body["content"]).decode("utf-8")
            recorded["puts"].append({"path": path, "body": body, "decoded": decoded, "auth": auth})
            return httpx.Response(200, json={"commit": {"sha": "commitsha999"}})
        if request.method == "POST" and path == f"/repos/{repo_full_name}/pulls":
            payload = json.loads(request.content)
            pr_num = 100 + len(recorded["prs"]) + 1
            recorded["prs"].append({"number": pr_num, **payload})
            recorded["pr_auths"].append(auth)
            return httpx.Response(
                201,
                json={
                    "number": pr_num,
                    "html_url": f"https://github.com/{repo_full_name}/pull/{pr_num}",
                    "state": "open",
                    "head": {"ref": payload["head"]},
                    "base": {"ref": payload["base"]},
                },
            )
        if request.method == "POST" and path.startswith(f"/repos/{repo_full_name}/issues/") and path.endswith("/labels"):
            recorded["labels"].append(json.loads(request.content))
            return httpx.Response(200, json=[])
        if request.method == "POST" and path == f"/repos/{repo_full_name}/check-runs":
            payload = json.loads(request.content)
            recorded["check_runs"].append(payload)
            return httpx.Response(201, json={"id": 9001, "name": payload.get("name")})
        return httpx.Response(404, json={"message": f"Unhandled mock route {request.method} {path}"})

    monkeypatch.setattr(
        github_svc.httpx,
        "Client",
        lambda *args, **kwargs: _ORIG_HTTPX_CLIENT(transport=httpx.MockTransport(_handler)),
    )
    return recorded


def test_fix_pr_uses_github_app_bot_when_configured(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns()
    recorded = _install_github_mock(monkeypatch)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    monkeypatch.setenv("GITHUB_APP_ID", "998877")
    monkeypatch.setenv("GITHUB_APP_SLUG", "veritas-autofix")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_PEM", pem)

    assert len(github_svc._build_github_app_jwt().split(".")) == 3

    _login(client, "bot_owner@example.com")
    resp = client.post(f"/workspace/findings/{ctx['f1']}/fix-pr")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["actor_mode"] == "github_app_bot"
    assert data["pr_number"] == 101
    assert recorded["pr_auths"] == ["Bearer ghs_mock_installation_token"]
    # Omit custom author for GitHub App so commits stay Verified and map to [bot]
    assert "author" not in recorded["puts"][0]["body"]
    assert "requests>=2.32.2" in recorded["puts"][0]["decoded"]
    assert recorded["labels"][0]["labels"] == ["veritas-autofix", "security"]
    assert recorded["check_runs"][0]["name"] == "veritas-autofix[bot]"


def test_fix_pr_uses_bot_account_pat_for_contributor_and_falls_back(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns()
    recorded = _install_github_mock(monkeypatch, bot_push_allowed=True)
    monkeypatch.delenv("GITHUB_APP_ID", raising=False)
    monkeypatch.setenv("GITHUB_BOT_TOKEN", "ghp_veritas_bot_pat_123")

    _login(client, "bot_owner@example.com")
    resp = client.post(f"/workspace/findings/{ctx['f1']}/fix-pr")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["actor_mode"] == "bot_account"
    assert recorded["pr_auths"] == ["Bearer ghp_veritas_bot_pat_123"]
    # Omit author override so GitHub attributes both commit & PR to bot contributor account
    assert "author" not in recorded["puts"][0]["body"]

    # If bot PAT has no push access on another repo, gracefully fall back to owner OAuth + bot commit author
    ctx2 = _setup_repo_with_vulns(owner_email="other_owner@example.com", repo_id=7202, repo_full_name="other/no-bot")
    recorded2 = _install_github_mock(monkeypatch, repo_id=7202, repo_full_name="other/no-bot", bot_push_allowed=False)
    _login(client, "other_owner@example.com")
    resp2 = client.post(f"/workspace/findings/{ctx2['f1']}/fix-pr")
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["actor_mode"] == "oauth_bot_identity"
    assert recorded2["puts"][0]["body"]["author"]["name"] == "veritas-autofix[bot]"
    assert (
        recorded2["puts"][0]["body"]["author"]["email"]
        == "370767269+veritas-autofix[bot]@users.noreply.github.com"
    )


def test_pr_webhook_syncs_merged_status_and_blocks_console_bloat(client: TestClient, monkeypatch):
    hook_secret = "autofix-webhook-secret-xyz"
    ctx = _setup_repo_with_vulns(webhook_secret=hook_secret)
    _install_github_mock(monkeypatch)

    _login(client, "bot_owner@example.com")
    # Removed standalone AutoFix Bot page/endpoints should not be exposed
    assert client.get("/workspace/autofix/status").status_code == 404
    pr_resp = client.post(f"/workspace/findings/{ctx['f1']}/fix-pr")
    assert pr_resp.status_code == 200
    pr_num = pr_resp.json()["pr_number"]

    # Find recorded job & simulate GitHub PR merge webhook
    payload = {
        "action": "closed",
        "repository": {"id": 7101, "full_name": "sec-owner/autofix-app", "default_branch": "main"},
        "pull_request": {"number": pr_num, "merged": True},
    }
    raw = json.dumps(payload).encode("utf-8")
    sig = "sha256=" + hmac.new(hook_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    hook_resp = client.post(
        "/webhooks/github",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        },
    )
    assert hook_resp.status_code == 200
    assert hook_resp.json()["next_state"] == "merged"

    with db.SessionLocal() as session:
        append_project_autofix_policy(
            session,
            ctx["project_id"],
            actor_user_id=ctx["owner_id"],
            enabled=False,
            commit=True,
        )
        finding = get_finding(session, ctx["f1"])
        assert finding is not None
        assert finding.remediation_pr_state == "merged"

        # SQLite immutability triggers remain active on autofix ledger tables
        for tbl in ("project_autofix_policies", "autofix_jobs", "autofix_job_events"):
            with pytest.raises(DBAPIError, match="immutable"):
                session.execute(
                    text(
                        f"UPDATE {tbl} SET project_id = 'tampered'"
                        if tbl != "autofix_job_events"
                        else f"UPDATE {tbl} SET status = 'tampered'"
                    )
                )
            session.rollback()
            with pytest.raises(DBAPIError, match="immutable"):
                session.execute(text(f"DELETE FROM {tbl}"))
            session.rollback()


def test_postgres_autofix_alembic_and_immutability():
    pg_url = os.environ.get("VERITAS_TEST_PG_URL")
    if not pg_url:
        pytest.skip("Set VERITAS_TEST_PG_URL to run PostgreSQL 18 AutoFix Alembic tests")

    orig_url = db.DATABASE_URL
    orig_env_url = os.environ.get("DATABASE_URL")
    try:
        os.environ["DATABASE_URL"] = pg_url
        db.reload_engine(pg_url)
        drop_v2_ledger_objects(db.engine)
        db.Base.metadata.drop_all(bind=db.engine)
        with db.engine.begin() as conn:
            conn.exec_driver_sql("DROP TABLE IF EXISTS alembic_version CASCADE")

        cfg = AlembicConfig(str(ALEMBIC_INI))
        alembic_command.upgrade(cfg, "head")
        alembic_command.downgrade(cfg, "0001_v2_ledger")
        with db.SessionLocal() as session:
            assert session.execute(text("SELECT to_regclass('autofix_jobs')")).scalar() is None

        alembic_command.upgrade(cfg, "head")
        with db.SessionLocal() as session:
            bootstrap_admin_account(session)
            assert session.execute(text("SELECT to_regclass('autofix_jobs')")).scalar() == "autofix_jobs"
            assert (
                session.execute(text("SELECT to_regclass('v_autofix_jobs_current')")).scalar()
                == "v_autofix_jobs_current"
            )

            u = create_user(
                session,
                email="pg_autofix@example.com",
                password_hash=hash_password("ValidPass!1234"),
                role="user",
                status="active",
                email_verified_at=utcnow(),
                approved_at=utcnow(),
            )
            proj = create_project(session, owner_user_id=u.id, name="PG AutoFix Repo")
            scan = create_scan(
                session,
                project_id=proj.id,
                created_by_user_id=u.id,
                target="org/pg-af",
                status="completed",
            )
            append_project_autofix_policy(session, proj.id, actor_user_id=u.id, enabled=True, min_severity="high", commit=True)
            job = record_autofix_job(
                session,
                project_id=proj.id,
                scan_id=scan.id,
                trigger_source="manual_single",
                mode="source_patch",
                target_file="requirements.txt",
                finding_ids=["f-1"],
                triggered_by_user_id=u.id,
                status="opened",
                pr_url="https://github.com/org/pg-af/pull/12",
                pr_number=12,
                branch_name="veritas/fix-req",
                base_branch="main",
                actor_mode="github_app_bot",
                patch_count=1,
                commit=True,
            )
            assert get_autofix_job(session, job.id) is not None
            chain = verify_state_history_chain(session)
            assert chain["valid"] is True

            with pytest.raises(DBAPIError, match="immutable ledger violation"):
                session.execute(text("UPDATE project_autofix_policies SET enabled = FALSE"))
            session.rollback()
            with pytest.raises(DBAPIError, match="immutable ledger violation"):
                session.execute(text("DELETE FROM autofix_job_events"))
            session.rollback()
    finally:
        if orig_env_url is not None:
            os.environ["DATABASE_URL"] = orig_env_url
        else:
            os.environ.pop("DATABASE_URL", None)
        db.reload_engine(orig_url)
