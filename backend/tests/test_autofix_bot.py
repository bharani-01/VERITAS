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
from app.services.store_autofix import get_autofix_job, record_autofix_job  # noqa: E402
from app.services.store_identity import create_user, upsert_github_connection  # noqa: E402
from app.services.store_projects import append_project_repo_link, create_project  # noqa: E402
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
    app_installed: bool = True,
):
    recorded: dict[str, list] = {
        "puts": [],
        "prs": [],
        "labels": [],
        "check_runs": [],
        "install_auths": [],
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
            return httpx.Response(
                200,
                json={
                    "id": repo_id,
                    "full_name": repo_full_name,
                    "default_branch": "main",
                    "permissions": {"admin": True, "push": True, "pull": True},
                },
            )
        if request.method == "GET" and path == f"/repos/{repo_full_name}/installation":
            recorded["install_auths"].append(auth)
            if not app_installed:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(
                200,
                json={
                    "id": 777,
                    "account": {"login": repo_full_name.split("/")[0]},
                    "html_url": "https://github.com/settings/installations/777",
                },
            )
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


def _set_test_github_app(monkeypatch) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    monkeypatch.setenv("GITHUB_APP_ID", "6285587")
    monkeypatch.setenv("GITHUB_APP_SLUG", "veritas-autofix")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_PEM", pem)


def test_fix_pr_uses_github_app_bot_exact_aikido_parity(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns()
    recorded = _install_github_mock(monkeypatch, app_installed=True)
    _set_test_github_app(monkeypatch)

    assert len(github_svc._build_github_app_jwt().split(".")) == 3

    _login(client, "bot_owner@example.com")
    resp = client.post(f"/workspace/findings/{ctx['f1']}/fix-pr")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["actor_mode"] == "github_app_bot"
    assert data["install_url"] is None
    assert data["pr_number"] == 101
    assert recorded["pr_auths"] == ["Bearer ghs_mock_installation_token"]
    # Omit author/committer so GitHub signs verified web-flow commit attributed to veritas-autofix[bot]
    assert "author" not in recorded["puts"][0]["body"]
    assert "requests>=2.32.2" in recorded["puts"][0]["decoded"]
    assert recorded["labels"][0]["labels"] == ["veritas-autofix", "security"]
    assert recorded["check_runs"][0]["name"] == "veritas-autofix[bot]"


def test_fix_pr_falls_back_with_bot_noreply_when_app_not_installed(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns(owner_email="no_install@example.com", repo_id=7202, repo_full_name="other/no-install")
    recorded = _install_github_mock(monkeypatch, repo_id=7202, repo_full_name="other/no-install", app_installed=False)
    _set_test_github_app(monkeypatch)

    _login(client, "no_install@example.com")
    resp = client.post(f"/workspace/findings/{ctx['f1']}/fix-pr")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["actor_mode"] == "oauth_bot_identity"
    assert data["install_url"] == "https://github.com/apps/veritas-autofix/installations/new"
    assert recorded["pr_auths"] == ["Bearer gho_bot_test_oauth_token"]
    assert recorded["puts"][0]["body"]["author"]["name"] == "veritas-autofix[bot]"
    assert (
        recorded["puts"][0]["body"]["author"]["email"]
        == "370767269+veritas-autofix[bot]@users.noreply.github.com"
    )
    assert recorded["check_runs"] == []


def test_bot_installation_status_and_verify_endpoint(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns()
    _set_test_github_app(monkeypatch)
    _install_github_mock(monkeypatch, app_installed=False)

    _login(client, "bot_owner@example.com")
    st_resp = client.get("/workspace/github/status")
    assert st_resp.status_code == 200, st_resp.text
    autofix_app = st_resp.json()["autofix_app"]
    assert autofix_app["github_app_configured"] is True
    assert autofix_app["github_app_slug"] == "veritas-autofix"
    assert autofix_app["install_url"] == "https://github.com/apps/veritas-autofix/installations/new"

    before_repo = client.get("/workspace/github/bot-status?repo=sec-owner/autofix-app")
    assert before_repo.status_code == 200, before_repo.text
    assert before_repo.json()["installed"] is False
    assert before_repo.json()["installation_id"] is None
    assert before_repo.json()["install_url"] == "https://github.com/apps/veritas-autofix/installations/new"

    before_proj = client.get(f"/workspace/github/bot-status?project_id={ctx['project_id']}")
    assert before_proj.status_code == 200, before_proj.text
    assert before_proj.json()["installed"] is False
    assert before_proj.json()["repo_full_name"] == "sec-owner/autofix-app"

    bad_repo = client.get("/workspace/github/bot-status?repo=../bad/path")
    assert bad_repo.status_code == 400

    # Simulate user installing veritas-autofix on GitHub and clicking Verify
    _install_github_mock(monkeypatch, app_installed=True)
    after_proj = client.get(f"/workspace/github/bot-status?project_id={ctx['project_id']}")
    assert after_proj.status_code == 200, after_proj.text
    verified = after_proj.json()
    assert verified["installed"] is True
    assert verified["installation_id"] == 777
    assert verified["account_login"] == "sec-owner"
    assert verified["installation_url"] == "https://github.com/settings/installations/777"

    _make_active_user("outsider@example.com")
    _login(client, "outsider@example.com")
    denied = client.get(f"/workspace/github/bot-status?project_id={ctx['project_id']}")
    assert denied.status_code == 404


def test_pr_webhook_syncs_merged_status_and_triggers(client: TestClient, monkeypatch):
    hook_secret = "autofix-webhook-secret-xyz"
    ctx = _setup_repo_with_vulns(webhook_secret=hook_secret)
    _install_github_mock(monkeypatch, app_installed=False)

    _login(client, "bot_owner@example.com")
    assert client.get("/workspace/autofix/status").status_code == 404
    pr_resp = client.post(f"/workspace/findings/{ctx['f1']}/fix-pr")
    assert pr_resp.status_code == 200
    pr_num = pr_resp.json()["pr_number"]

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
        finding = get_finding(session, ctx["f1"])
        assert finding is not None
        assert finding.remediation_pr_state == "merged"

        for tbl in ("autofix_jobs", "autofix_job_events"):
            with pytest.raises(DBAPIError, match="immutable"):
                session.execute(
                    text(
                        f"UPDATE {tbl} SET project_id = 'tampered'"
                        if tbl == "autofix_jobs"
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
                session.execute(text("UPDATE autofix_jobs SET mode = 'tampered'"))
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


def test_remediation_confidence_guided_todo_and_ai_prompt(client: TestClient):
    from app.services import remediation as remediation_svc

    ctx = _setup_repo_with_vulns()
    with db.SessionLocal() as session:
        major_sca = create_finding_occurrence(
            session,
            scan_id=ctx["scan_id"],
            engine="osv",
            rule_id="CVE-2026-20001",
            vuln_family="sca",
            cwe="CWE-1321",
            severity="high",
            title="CVE-2026-20001 in lodash",
            file_path="package.json",
            line_start=5,
            cve_id="CVE-2026-20001",
            raw_payload={"package_name": "lodash", "installed_version": "3.10.1", "fixed_version": "4.17.21"},
            commit=False,
        )
        secret_finding = create_finding_occurrence(
            session,
            scan_id=ctx["scan_id"],
            engine="gitleaks",
            rule_id="generic-api-key",
            vuln_family="secret",
            cwe="CWE-798",
            severity="high",
            title="Exposed Generic API Key",
            file_path="backend/app/settings.py",
            line_start=12,
            snippet='API_KEY = "sk_live_example_secret_12345"',
            commit=False,
        )
        sast_finding = create_finding_occurrence(
            session,
            scan_id=ctx["scan_id"],
            engine="semgrep",
            rule_id="python.lang.security.audit.exec-detected",
            vuln_family="sast",
            cwe="CWE-78",
            severity="high",
            title="Command injection risk via shell=True",
            file_path="backend/runner.py",
            line_start=3,
            snippet="subprocess.run(cmd, shell=True)",
            commit=True,
        )
        session.commit()
        major_id, secret_id = major_sca.id, secret_finding.id

        # Direct unit verification of live-file dry-run + Python AST syntax check
        live_py = {
            "content": "import subprocess\n\ndef run_it(cmd):\n    return subprocess.run(cmd, shell=True)\n"
        }
        good_diff = (
            "--- a/backend/runner.py\n+++ b/backend/runner.py\n"
            "@@ -3,2 +3,2 @@\n def run_it(cmd):\n"
            "-    return subprocess.run(cmd, shell=True)\n"
            "+    return subprocess.run(cmd, shell=False)\n"
        )
        good_assess = remediation_svc._assess_remediation(
            sast_finding,
            project_name="AutoFix Demo App",
            file_info=live_py,
            target_path="backend/runner.py",
            code_ctx=live_py["content"],
            unified_diff=good_diff,
            det_applicable=False,
            ai_generated=True,
        )
        assert good_assess["remediation_kind"] == "code_fix"
        assert good_assess["confidence"] == "high"
        assert good_assess["confidence_score"] >= 85
        assert good_assess["diff_verified"] is True

        broken_diff = (
            "--- a/backend/runner.py\n+++ b/backend/runner.py\n"
            "@@ -3,2 +3,2 @@\n def run_it(cmd):\n"
            "-    return subprocess.run(cmd, shell=True)\n"
            "+    return subprocess.run(cmd, shell=False\n"
        )
        bad_assess = remediation_svc._assess_remediation(
            sast_finding,
            project_name="AutoFix Demo App",
            file_info=live_py,
            target_path="backend/runner.py",
            code_ctx=live_py["content"],
            unified_diff=broken_diff,
            det_applicable=False,
            ai_generated=True,
        )
        assert bad_assess["remediation_kind"] == "guided_todo"
        assert bad_assess["confidence"] == "low"
        assert bad_assess["confidence_score"] == 25
        assert bad_assess["diff_verified"] is False

    _login(client, "bot_owner@example.com")

    # Small non-major SCA bump -> code_fix + high confidence
    small_resp = client.post(f"/workspace/findings/{ctx['f1']}/fix-plan")
    assert small_resp.status_code == 200, small_resp.text
    small_plan = small_resp.json()
    assert small_plan["remediation_kind"] == "code_fix"
    assert small_plan["confidence"] == "high"
    assert small_plan["confidence_score"] >= 85
    assert "requirements.txt" in small_plan["ai_fix_prompt"]
    assert len(small_plan["todo_steps"]) >= 3

    # Major SCA version bump -> code_fix + medium confidence warning
    major_resp = client.post(f"/workspace/findings/{major_id}/fix-plan")
    assert major_resp.status_code == 200, major_resp.text
    major_plan = major_resp.json()
    assert major_plan["remediation_kind"] == "code_fix"
    assert major_plan["confidence"] == "medium"
    assert major_plan["confidence_score"] == 72

    # Exposed secret -> guided_todo + actionable TODO checklist + AI prompt
    sec_resp = client.post(f"/workspace/findings/{secret_id}/fix-plan")
    assert sec_resp.status_code == 200, sec_resp.text
    sec_plan = sec_resp.json()
    assert sec_plan["remediation_kind"] == "guided_todo"
    assert sec_plan["confidence"] == "low"
    assert sec_plan["confidence_score"] <= 45
    assert any("Revoke and rotate" in step for step in sec_plan["todo_steps"])
    assert "backend/app/settings.py:12" in sec_plan["ai_fix_prompt"]
    assert "sk_live_example_secret_12345" in sec_plan["ai_fix_prompt"]

    # Strict code-only PR guard rejects guided_todo spec fallback cleanly
    strict_pr = client.post(f"/workspace/findings/{secret_id}/fix-pr", json={"allow_spec_pr": False})
    assert strict_pr.status_code == 422
