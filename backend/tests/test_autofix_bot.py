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
from app.db.ledger_ddl import apply_v2_ledger_ddl, drop_v2_ledger_objects  # noqa: E402
from app.main import app  # noqa: E402
from app.services import autofix_bot as autofix_svc  # noqa: E402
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
    get_project,
    upsert_project_membership,
)
from app.services.store_scans import create_finding_occurrence, create_scan, get_scan  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_INI = REPO_ROOT / "backend" / "alembic.ini"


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
            commit=False,
        )
        f2 = create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="osv",
            rule_id="CVE-2026-200111",
            vuln_family="sca",
            cwe="CWE-937",
            severity="high",
            title="CVE-2026-200111 in urllib3 1.26.5",
            file_path="requirements.txt",
            line_start=3,
            cve_id="CVE-2026-200111",
            raw_payload={"package_name": "urllib3", "installed_version": "1.26.5", "fixed_version": "2.0.7"},
            commit=False,
        )
        f_low = create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="semgrep",
            rule_id="python.lang.security.audit.minor",
            vuln_family="sast",
            severity="low",
            title="Low severity lint advisory",
            file_path="app/main.py",
            line_start=12,
            commit=False,
        )
        session.commit()
        return {
            "owner_id": owner_id,
            "project_id": proj.id,
            "scan_id": scan.id,
            "f1": f1.id,
            "f2": f2.id,
            "f_low": f_low.id,
        }


def _install_github_mock(monkeypatch, *, repo_id: int = 7101, repo_full_name: str = "sec-owner/autofix-app"):
    recorded: dict[str, list] = {
        "puts": [],
        "prs": [],
        "labels": [],
        "comments": [],
        "check_runs": [],
        "install_auths": [],
    }
    req_txt = "fastapi>=0.115\nrequests==2.31.0\nurllib3==1.26.5\n"

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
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
            recorded["install_auths"].append(request.headers.get("authorization", ""))
            return httpx.Response(200, json={"id": 777})
        if request.method == "POST" and path == "/app/installations/777/access_tokens":
            recorded["install_auths"].append(request.headers.get("authorization", ""))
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
            recorded["puts"].append({"path": path, "body": body, "decoded": decoded})
            return httpx.Response(200, json={"commit": {"sha": "commitsha999"}})
        if request.method == "POST" and path == f"/repos/{repo_full_name}/pulls":
            payload = json.loads(request.content)
            pr_num = 100 + len(recorded["prs"]) + 1
            recorded["prs"].append({"number": pr_num, **payload})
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
        if request.method == "POST" and path.startswith(f"/repos/{repo_full_name}/issues/") and path.endswith("/comments"):
            payload = json.loads(request.content)
            recorded["comments"].append({"path": path, "body": payload.get("body", "")})
            return httpx.Response(201, json={"id": 9901, "html_url": f"https://github.com/{repo_full_name}/pull/55#issuecomment-9901"})
        if request.method == "POST" and path == f"/repos/{repo_full_name}/check-runs":
            payload = json.loads(request.content)
            recorded["check_runs"].append(payload)
            return httpx.Response(201, json={"id": 9001, "name": payload.get("name")})
        return httpx.Response(404, json={"message": f"Unhandled mock route {request.method} {path}"})

    real_client = httpx.Client
    monkeypatch.setattr(
        github_svc.httpx,
        "Client",
        lambda *args, **kwargs: real_client(transport=httpx.MockTransport(_handler)),
    )
    return recorded


def test_batch_manifest_consolidation_and_dedup(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns()
    recorded = _install_github_mock(monkeypatch)

    _login(client, "bot_owner@example.com")
    run_resp = client.post(
        f"/workspace/projects/{ctx['project_id']}/autofix/run",
        json={"scan_id": ctx["scan_id"]},
    )
    assert run_resp.status_code == 200, run_resp.text
    data = run_resp.json()
    assert data["prs_opened"] == 1
    assert data["prs_reused"] == 0
    assert data["patched_findings_count"] == 2
    assert len(data["jobs"]) == 1
    job = data["jobs"][0]
    assert job["mode"] == "batch_manifest"
    assert job["target_file"] == "requirements.txt"
    assert job["pr_number"] == 101
    assert job["patch_count"] == 2
    assert job["actor_mode"] == "oauth_bot_identity"
    assert set(job["finding_ids"]) == {ctx["f1"], ctx["f2"]}

    # Verify both upgrades consolidated into 1 commit with bot author identity and labels
    assert len(recorded["puts"]) == 1
    patched_txt = recorded["puts"][0]["decoded"]
    assert "requests>=2.32.2" in patched_txt
    assert "urllib3>=2.0.7" in patched_txt
    assert recorded["puts"][0]["body"]["author"]["name"] == "veritas-autofix[bot]"
    assert recorded["labels"][0]["labels"] == ["veritas-autofix", "security"]

    # Both findings now track PR #101; low finding skipped at default high threshold
    findings_resp = client.get(f"/workspace/scans/{ctx['scan_id']}/findings")
    assert findings_resp.status_code == 200
    by_id = {item["id"]: item for item in findings_resp.json()["items"]}
    assert by_id[ctx["f1"]]["remediation_pr_number"] == 101
    assert by_id[ctx["f2"]]["remediation_pr_number"] == 101
    assert by_id[ctx["f_low"]]["remediation_pr_number"] is None

    # Second run skips already-open patched findings cleanly without duplicate PRs
    second = client.post(
        f"/workspace/projects/{ctx['project_id']}/autofix/run",
        json={"scan_id": ctx["scan_id"]},
    )
    assert second.status_code == 200
    assert second.json()["eligible_count"] == 0
    assert second.json()["prs_opened"] == 0


def test_post_scan_autofix_hook_enabled_and_disabled(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns()
    _install_github_mock(monkeypatch)

    with db.SessionLocal() as session:
        actor = type("U", (), {"id": ctx["owner_id"], "email": "bot_owner@example.com", "display_name": "Owner"})()
        scan = get_scan(session, ctx["scan_id"])
        project = get_project(session, ctx["project_id"])
        assert autofix_svc.maybe_run_autofix_after_scan(session, actor, scan, project) is None

    _login(client, "bot_owner@example.com")
    patch_resp = client.patch(
        f"/workspace/projects/{ctx['project_id']}/autofix",
        json={
            "enabled": True,
            "auto_open_pr_on_scan": True,
            "batch_manifest_prs": True,
            "min_severity": "high",
            "max_prs_per_scan": 4,
        },
    )
    assert patch_resp.status_code == 200, patch_resp.text
    assert patch_resp.json()["policy"]["enabled"] is True
    assert patch_resp.json()["policy"]["auto_open_pr_on_scan"] is True

    with db.SessionLocal() as session:
        actor = type("U", (), {"id": ctx["owner_id"], "email": "bot_owner@example.com", "display_name": "Owner"})()
        scan = get_scan(session, ctx["scan_id"])
        project = get_project(session, ctx["project_id"])
        res = autofix_svc.maybe_run_autofix_after_scan(session, actor, scan, project)
        assert res is not None
        assert res["trigger_source"] == "scan_completed"
        assert res["prs_opened"] == 1
        assert res["patched_findings_count"] == 2

    status_resp = client.get("/workspace/autofix/status")
    assert status_resp.status_code == 200
    st = status_resp.json()
    assert st["bot"]["totals"]["jobs"] == 1
    assert st["bot"]["totals"]["open_prs"] == 1
    assert st["bot"]["totals"]["patched_findings"] == 2


def test_github_app_bot_jwt_check_run_and_status(client: TestClient, monkeypatch):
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

    jwt_tok = github_svc._build_github_app_jwt()
    assert len(jwt_tok.split(".")) == 3

    _login(client, "bot_owner@example.com")
    status_resp = client.get("/workspace/autofix/status")
    assert status_resp.status_code == 200
    bot_info = status_resp.json()["bot"]
    assert bot_info["github_app_configured"] is True
    assert bot_info["install_url"] == "https://github.com/apps/veritas-autofix/installations/new"

    run_resp = client.post(
        f"/workspace/projects/{ctx['project_id']}/autofix/run",
        json={"scan_id": ctx["scan_id"]},
    )
    assert run_resp.status_code == 200, run_resp.text
    res = run_resp.json()
    assert res["prs_opened"] == 1
    assert res["jobs"][0]["actor_mode"] == "github_app_bot"
    assert len(recorded["install_auths"]) == 2
    assert all(hdr.startswith("Bearer eyJ") for hdr in recorded["install_auths"])
    assert len(recorded["check_runs"]) == 1
    assert recorded["check_runs"][0]["name"] == "veritas-autofix[bot]"


def test_webhooks_pr_lifecycle_and_slash_commands(client: TestClient, monkeypatch):
    hook_secret = "autofix-webhook-secret-xyz"
    ctx = _setup_repo_with_vulns(webhook_secret=hook_secret)
    recorded = _install_github_mock(monkeypatch)

    with db.SessionLocal() as session:
        append_project_autofix_policy(
            session,
            ctx["project_id"],
            actor_user_id=ctx["owner_id"],
            enabled=True,
            pr_commands_enabled=True,
            commit=True,
        )
        seed_job = record_autofix_job(
            session,
            project_id=ctx["project_id"],
            scan_id=ctx["scan_id"],
            trigger_source="manual_batch",
            mode="single_fix",
            target_file="Dockerfile",
            finding_ids=[ctx["f1"]],
            triggered_by_user_id=ctx["owner_id"],
            status="opened",
            pr_url="https://github.com/sec-owner/autofix-app/pull/55",
            pr_number=55,
            branch_name="veritas-autofix/docker-55",
            base_branch="main",
            actor_mode="oauth_bot_identity",
            patch_count=1,
            summary_text="Seed open PR for webhook merge sync",
            commit=True,
        )
        seed_job_id = seed_job.id

    def _send_webhook(event_name: str, payload_obj: dict):
        raw = json.dumps(payload_obj).encode("utf-8")
        sig = "sha256=" + hmac.new(hook_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        return client.post(
            "/webhooks/github",
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": event_name,
                "X-Hub-Signature-256": sig,
            },
        )

    repo_obj = {"id": 7101, "full_name": "sec-owner/autofix-app", "default_branch": "main"}

    # 1. Untrusted NONE commenter cannot trigger /veritas fix
    unauth = _send_webhook(
        "issue_comment",
        {
            "action": "created",
            "repository": repo_obj,
            "issue": {"number": 55, "pull_request": {"url": "https://api.github.com/..."}},
            "comment": {"body": "/veritas fix", "author_association": "NONE"},
        },
    )
    assert unauth.status_code == 200
    assert unauth.json()["skipped"] == "unauthorized_commenter"
    assert len(recorded["prs"]) == 0
    assert len(recorded["comments"]) == 0

    # 2. OWNER /veritas status posts summary comment
    status_cmd = _send_webhook(
        "issue_comment",
        {
            "action": "created",
            "repository": repo_obj,
            "issue": {"number": 55, "pull_request": {"url": "https://api.github.com/..."}},
            "comment": {"body": "/veritas status", "author_association": "OWNER"},
        },
    )
    assert status_cmd.status_code == 200
    assert status_cmd.json()["command"] == "status"
    assert len(recorded["comments"]) == 1
    assert "VERITAS Security Status" in recorded["comments"][0]["body"]

    # 3. COLLABORATOR /veritas fix executes AutoFix Bot PR & comments back on PR
    fix_cmd = _send_webhook(
        "issue_comment",
        {
            "action": "created",
            "repository": repo_obj,
            "issue": {"number": 55, "pull_request": {"url": "https://api.github.com/..."}},
            "comment": {"body": "@veritas-autofix fix please", "author_association": "COLLABORATOR"},
        },
    )
    assert fix_cmd.status_code == 200
    fix_res = fix_cmd.json()
    assert fix_res["command"] == "fix"
    assert fix_res["autofix"]["prs_opened"] == 1
    assert len(recorded["comments"]) == 2
    assert "Remediation Run" in recorded["comments"][1]["body"]

    # 4. pull_request closed+merged updates seeded job #55 append-only to merged
    merged_hook = _send_webhook(
        "pull_request",
        {
            "action": "closed",
            "repository": repo_obj,
            "pull_request": {"number": 55, "merged": True},
        },
    )
    assert merged_hook.status_code == 200
    assert merged_hook.json()["next_state"] == "merged"

    with db.SessionLocal() as session:
        refreshed = get_autofix_job(session, seed_job_id)
        assert refreshed is not None
        assert refreshed.status == "merged"

    _login(client, "bot_owner@example.com")
    jobs_resp = client.get(f"/workspace/autofix/jobs?project_id={ctx['project_id']}")
    assert jobs_resp.status_code == 200
    assert any(j["pr_number"] == 55 and j["status"] == "merged" for j in jobs_resp.json()["items"])


def test_autofix_rbac_and_sqlite_immutability_triggers(client: TestClient, monkeypatch):
    ctx = _setup_repo_with_vulns()
    _install_github_mock(monkeypatch)
    sec_lead_id = _make_active_user("bot_seclead@example.com")
    dev_id = _make_active_user("bot_dev@example.com")
    auditor_id = _make_active_user("bot_auditor@example.com")
    _make_active_user("bot_outsider@example.com")

    with db.SessionLocal() as session:
        upsert_project_membership(
            session,
            project_id=ctx["project_id"],
            user_id=sec_lead_id,
            actor_user_id=ctx["owner_id"],
            role="security_lead",
            invite_status="accepted",
            commit=False,
        )
        upsert_project_membership(
            session,
            project_id=ctx["project_id"],
            user_id=dev_id,
            actor_user_id=ctx["owner_id"],
            role="developer",
            invite_status="accepted",
            commit=False,
        )
        upsert_project_membership(
            session,
            project_id=ctx["project_id"],
            user_id=auditor_id,
            actor_user_id=ctx["owner_id"],
            role="auditor",
            invite_status="accepted",
            commit=False,
        )
        session.commit()

    # Outsider -> 404
    _login(client, "bot_outsider@example.com")
    assert client.get(f"/workspace/projects/{ctx['project_id']}/autofix").status_code == 404
    assert client.patch(f"/workspace/projects/{ctx['project_id']}/autofix", json={"enabled": True}).status_code == 404
    client.post("/auth/logout")

    # Auditor -> read OK, write forbidden
    _login(client, "bot_auditor@example.com")
    assert client.get(f"/workspace/projects/{ctx['project_id']}/autofix").status_code == 200
    assert client.patch(f"/workspace/projects/{ctx['project_id']}/autofix", json={"enabled": True}).status_code == 403
    assert client.post(f"/workspace/projects/{ctx['project_id']}/autofix/run", json={}).status_code == 403
    client.post("/auth/logout")

    # Developer -> cannot edit policy or trigger bot
    _login(client, "bot_dev@example.com")
    assert client.patch(f"/workspace/projects/{ctx['project_id']}/autofix", json={"enabled": True}).status_code == 403
    assert client.post(f"/workspace/projects/{ctx['project_id']}/autofix/run", json={}).status_code == 403
    client.post("/auth/logout")

    # Security lead -> cannot overwrite owner policy, CAN trigger bot run
    _login(client, "bot_seclead@example.com")
    assert client.patch(f"/workspace/projects/{ctx['project_id']}/autofix", json={"enabled": True}).status_code == 403
    sec_run = client.post(
        f"/workspace/projects/{ctx['project_id']}/autofix/run",
        json={"scan_id": ctx["scan_id"]},
    )
    assert sec_run.status_code == 200, sec_run.text
    client.post("/auth/logout")

    # Owner -> CAN update policy
    _login(client, "bot_owner@example.com")
    own_patch = client.patch(
        f"/workspace/projects/{ctx['project_id']}/autofix",
        json={"enabled": True, "min_severity": "low"},
    )
    assert own_patch.status_code == 200
    assert own_patch.json()["policy"]["min_severity"] == "low"

    # SQLite BEFORE UPDATE/DELETE triggers block tampering on AutoFix tables
    with db.SessionLocal() as session:
        for tbl in ("project_autofix_policies", "autofix_jobs", "autofix_job_events"):
            with pytest.raises(DBAPIError, match="immutable"):
                session.execute(text(f"UPDATE {tbl} SET project_id = 'tampered'" if tbl != "autofix_job_events" else f"UPDATE {tbl} SET status = 'tampered'"))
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

        # Verify downgrade to 0001 cleanly removes 0002 objects and re-upgrade restores them
        alembic_command.downgrade(cfg, "0001_v2_ledger")
        with db.SessionLocal() as session:
            assert session.execute(text("SELECT to_regclass('autofix_jobs')")).scalar() is None
            assert session.execute(text("SELECT to_regclass('v_autofix_jobs_current')")).scalar() is None

        alembic_command.upgrade(cfg, "head")
        with db.SessionLocal() as session:
            bootstrap_admin_account(session)
            assert session.execute(text("SELECT to_regclass('autofix_jobs')")).scalar() == "autofix_jobs"
            assert session.execute(text("SELECT to_regclass('v_autofix_jobs_current')")).scalar() == "v_autofix_jobs_current"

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
            scan = create_scan(session, project_id=proj.id, created_by_user_id=u.id, target="org/pg-af", status="completed")
            append_project_autofix_policy(session, proj.id, actor_user_id=u.id, enabled=True, min_severity="low", commit=True)
            job = record_autofix_job(
                session,
                project_id=proj.id,
                scan_id=scan.id,
                trigger_source="manual_batch",
                mode="batch_manifest",
                target_file="requirements.txt",
                finding_ids=["f-1"],
                triggered_by_user_id=u.id,
                status="opened",
                pr_url="https://github.com/org/pg-af/pull/12",
                pr_number=12,
                branch_name="veritas-autofix/req",
                base_branch="main",
                actor_mode="oauth_bot_identity",
                patch_count=1,
                commit=True,
            )
            chain = verify_state_history_chain(session)
            assert chain["valid"] is True
            assert job.status == "opened"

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
