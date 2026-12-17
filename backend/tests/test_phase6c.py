from __future__ import annotations

import os
import tempfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

TEST_DB_DIR = tempfile.mkdtemp(prefix="veritas-phase6c-tests-")
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{Path(TEST_DB_DIR) / 'test_phase6c.db'}"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@example.com"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "StrongPass!123"
os.environ["EMAIL_DELIVERY_MODE"] = "Sink"
os.environ["TOKEN_ENCRYPTION_SECRET"] = "test-secret-for-phase6c-suite"

from app.core import database as db  # noqa: E402
from app.core.time import utcnow  # noqa: E402
from app.main import app  # noqa: E402
from app.services.auth import bootstrap_admin_account, ensure_schema, hash_password  # noqa: E402
from app.services.engines.dast_probe import (  # noqa: E402
    DastTargetBlockedError,
    run_dast_probe,
    validate_dast_target_url,
)
from app.services.http_traffic import refresh_blocked_ip_cache  # noqa: E402
from app.services.store_identity import create_user, upsert_github_connection  # noqa: E402
from app.services.store_projects import create_project, upsert_project_membership  # noqa: E402
from app.services.store_scans import create_finding_occurrence, create_scan  # noqa: E402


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
    db.reload_engine(f"sqlite:///{Path(TEST_DB_DIR) / 'test_phase6c.db'}")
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


def test_dast_live_url_probe_headers_cors_and_exposed_env():
    def _mock_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        origin = request.headers.get("origin")

        if path == "/.env":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                text="APP_ENV=staging\nPUBLIC_API_HOST=api.veritas.invalid\nFEATURE_FLAG=enabled\n",
            )
        if path == "/swagger.json":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<!DOCTYPE html><html><body><div id='root'>SPA</div></body></html>",
            )
        if path in ("/.git/HEAD", "/openapi.json"):
            return httpx.Response(404, text="Not Found")

        resp_headers = [
            ("Server", "nginx/1.18.0"),
            ("Set-Cookie", "session_id=xyz987; Path=/"),
        ]
        if origin == "https://evil-origin.veritas.invalid":
            resp_headers.append(("Access-Control-Allow-Origin", origin))
            resp_headers.append(("Access-Control-Allow-Credentials", "true"))

        return httpx.Response(200, headers=resp_headers, text="<html><body>Welcome</body></html>")

    mock_transport = httpx.MockTransport(_mock_handler)
    findings, meta = run_dast_probe(
        "https://vulnerable-web.example.com",
        transport=mock_transport,
        enforce_public_ip=False,
    )

    assert meta["available"] is True
    rule_ids = {f.rule_id for f in findings}
    assert "dast.header.csp" in rule_ids
    assert "dast.header.hsts" in rule_ids
    assert "dast.header.clickjacking" in rule_ids
    assert "dast.header.nosniff" in rule_ids
    assert "dast.header.version_disclosure" in rule_ids
    assert "dast.cookie.insecure" in rule_ids
    assert "dast.cors.origin_reflection" in rule_ids
    assert "dast.exposure.dotenv" in rule_ids
    assert "dast.exposure.swagger" not in rule_ids
    assert "dast.header.referrer_policy" in rule_ids


def test_dast_probe_extended_exposures_graphql_and_trace():
    def _mock_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "TRACE":
            return httpx.Response(200, text="TRACE / HTTP/1.1\r\nHost: app.example\r\n")
        if path == "/graphql" and request.method == "POST":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text='{"data":{"__schema":{"queryType":{"name":"Query"}}}}',
            )
        if path == "/actuator/env":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text='{"activeProfiles":["prod"],"propertySources":[]}',
            )
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html><body>OK</body></html>")

    findings, meta = run_dast_probe(
        "https://app.example.com",
        security_level="strict",
        transport=httpx.MockTransport(_mock_handler),
        enforce_public_ip=False,
    )
    assert meta["available"] is True
    rules = {f.rule_id for f in findings}
    assert "dast.http.trace_enabled" in rules
    assert "dast.api.graphql_introspection" in rules
    assert "dast.exposure.actuator_env" in rules


def test_dast_ssrf_private_ip_protection():
    with pytest.raises(DastTargetBlockedError):
        validate_dast_target_url("http://169.254.169.254/latest/meta-data/", enforce_public_ip=True)

    with pytest.raises(DastTargetBlockedError):
        validate_dast_target_url("http://127.0.0.1:8000/admin", enforce_public_ip=True)

    with pytest.raises(DastTargetBlockedError):
        validate_dast_target_url("http://localhost:3000", enforce_public_ip=True)

    with pytest.raises(DastTargetBlockedError):
        validate_dast_target_url("ftp://example.com/file", enforce_public_ip=True)


def test_finding_fix_plan_generation_and_authz(client: TestClient):
    owner_id = _make_active_user("fix_owner@example.com")
    _make_active_user("fix_stranger@example.com")

    with db.SessionLocal() as session:
        proj = create_project(session, owner_user_id=owner_id, name="Remediation PR App")

        scan = create_scan(
            session,
            project_id=proj.id,
            created_by_user_id=owner_id,
            target="https://github.com/example/remediation-app",
            status="succeeded",
        )

        finding = create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="osv",
            rule_id="CVE-2026-102268",
            vuln_family="sca",
            cwe="CWE-937",
            owasp_category="A06:2021-Vulnerable and Outdated Components",
            severity="critical",
            title="CVE-2026-102268 in requests 2.31.0",
            file_path="requirements.txt",
            line_start=4,
            cve_id="CVE-2026-102268",
            is_kev=True,
            epss_score=0.72,
            effective_priority_score=10.0,
            raw_payload={"package_name": "requests", "installed_version": "2.31.0", "fixed_version": "2.32.2"},
            commit=True,
        )
        finding_id = finding.id

    _login(client, "fix_owner@example.com")
    resp = client.post(f"/workspace/findings/{finding_id}/fix-plan")
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert plan["branch_name"].startswith("veritas/fix-")
    assert "CVE-2026-102268" in plan["commit_message"]
    assert "-requests==2.31.0" in plan["unified_diff"]
    assert "+requests>=2.32.2" in plan["unified_diff"]
    assert "CISA KEV Active Exploit" in plan["pr_body"]
    client.post("/auth/logout")

    _login(client, "fix_stranger@example.com")
    stranger_resp = client.post(f"/workspace/findings/{finding_id}/fix-plan")
    assert stranger_resp.status_code == 404


def test_active_ips_auto_quarantine_and_admin_unblock(client: TestClient):
    attacker_headers = {"X-Forwarded-For": "198.51.100.77"}

    attack_paths = [
        "/workspace/projects?q=' OR 1=1--",
        "/workspace/projects?q=UNION SELECT username, password FROM users",
        "/workspace/../../etc/passwd",
        "/workspace/projects?cmd=;cat /etc/shadow",
        "/workspace/projects?xss=<script>alert(1)</script>",
    ]
    for p in attack_paths:
        client.get(p, headers=attacker_headers)

    blocked_resp = client.get("/workspace/projects", headers=attacker_headers)
    assert blocked_resp.status_code == 403
    assert "quarantined by VERITAS Active IPS" in blocked_resp.json()["detail"]

    _login(client, "admin@example.com", "StrongPass!123")
    list_resp = client.get("/admin/security/blocked-ips")
    assert list_resp.status_code == 200
    ips = [item["ip_address"] for item in list_resp.json()["blocked_ips"]]
    assert "198.51.100.77" in ips

    del_resp = client.delete("/admin/security/blocked-ips/198.51.100.77")
    assert del_resp.status_code == 200
    assert del_resp.json()["unblocked"] is True

    restored_resp = client.get("/workspace/projects", headers=attacker_headers)
    assert restored_resp.status_code != 403


def test_finding_fix_pr_creation_persistence_and_rbac(client: TestClient, monkeypatch):
    import base64
    import json
    from app.core.crypto import encrypt_secret

    owner_id = _make_active_user("pr_owner@example.com")
    auditor_id = _make_active_user("pr_auditor@example.com")

    with db.SessionLocal() as session:
        upsert_github_connection(
            session,
            owner_id,
            github_user_id=9001,
            github_login="sec-owner",
            token_encrypted=encrypt_secret("gho_dummy_token_for_mock_pr"),
            scopes="read:user repo",
            commit=False,
        )
        proj = create_project(
            session,
            owner_user_id=owner_id,
            name="PR Live Repo",
            github_repo_id=5555,
            github_repo_full_name="sec-owner/pr-live-repo",
            github_default_branch="main",
        )
        project_id = proj.id

        upsert_project_membership(
            session,
            project_id=project_id,
            user_id=auditor_id,
            actor_user_id=owner_id,
            role="auditor",
            invite_status="accepted",
            commit=False,
        )
        scan = create_scan(
            session,
            project_id=project_id,
            created_by_user_id=owner_id,
            target="sec-owner/pr-live-repo",
            ref="main",
            status="succeeded",
        )
        scan_id = scan.id

        sca_finding = create_finding_occurrence(
            session,
            scan_id=scan_id,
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
        dast_finding = create_finding_occurrence(
            session,
            scan_id=scan_id,
            engine="veritas_dast",
            rule_id="dast.headers.csp",
            vuln_family="other",
            severity="medium",
            title="Missing Content-Security-Policy header",
            file_path="https://app.example.test",
            commit=False,
        )
        session.commit()
        sca_id = sca_finding.id
        dast_id = dast_finding.id

    recorded_puts: list[dict] = []
    created_prs: list[dict] = []

    def _github_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/repositories/5555":
            return httpx.Response(
                200,
                json={
                    "id": 5555,
                    "full_name": "sec-owner/pr-live-repo",
                    "default_branch": "main",
                    "owner": {"id": 9001, "login": "sec-owner"},
                    "permissions": {"admin": True, "push": True, "pull": True},
                },
            )
        if request.method == "GET" and path == "/repos/sec-owner/pr-live-repo/pulls":
            return httpx.Response(200, json=[])
        if request.method == "GET" and path == "/repos/sec-owner/pr-live-repo/git/ref/heads/main":
            return httpx.Response(200, json={"object": {"sha": "deadbeef0001"}})
        if request.method == "POST" and path == "/repos/sec-owner/pr-live-repo/git/refs":
            return httpx.Response(201, json={"ref": json.loads(request.content)["ref"]})
        if request.method == "GET" and path == "/repos/sec-owner/pr-live-repo/contents/requirements.txt":
            raw_req = base64.b64encode(b"fastapi>=0.115\nrequests==2.31.0\n").decode("ascii")
            return httpx.Response(200, json={"type": "file", "sha": "blobsha123", "encoding": "base64", "content": raw_req})
        if request.method == "GET" and path.startswith("/repos/sec-owner/pr-live-repo/contents/.veritas/"):
            return httpx.Response(404, json={"message": "Not Found"})
        if request.method == "PUT" and path.startswith("/repos/sec-owner/pr-live-repo/contents/"):
            body = json.loads(request.content)
            decoded = base64.b64decode(body["content"]).decode("utf-8")
            recorded_puts.append({"path": path, "body": body, "decoded": decoded})
            return httpx.Response(200, json={"commit": {"sha": "commitsha999"}})
        if request.method == "POST" and path == "/repos/sec-owner/pr-live-repo/pulls":
            payload = json.loads(request.content)
            pr_num = 41 + len(created_prs) + 1
            created_prs.append(payload)
            return httpx.Response(
                201,
                json={
                    "number": pr_num,
                    "html_url": f"https://github.com/sec-owner/pr-live-repo/pull/{pr_num}",
                    "state": "open",
                    "head": {"ref": payload["head"]},
                    "base": {"ref": payload["base"]},
                },
            )
        return httpx.Response(404, json={"message": f"Unhandled mock route {request.method} {path}"})

    from app.services import github as github_svc

    real_client = httpx.Client
    monkeypatch.setattr(
        github_svc.httpx,
        "Client",
        lambda *args, **kwargs: real_client(transport=httpx.MockTransport(_github_handler)),
    )

    # Read-only auditor must be blocked from opening PRs
    _login(client, "pr_auditor@example.com")
    auditor_resp = client.post(f"/workspace/findings/{sca_id}/fix-pr")
    assert auditor_resp.status_code == 403
    client.post("/auth/logout")

    # Owner opens PR for SCA finding (direct source_patch on requirements.txt)
    _login(client, "pr_owner@example.com")
    pr_resp = client.post(f"/workspace/findings/{sca_id}/fix-pr")
    assert pr_resp.status_code == 200, pr_resp.text
    pr_data = pr_resp.json()
    assert pr_data["pr_number"] == 42
    assert pr_data["pr_url"] == "https://github.com/sec-owner/pr-live-repo/pull/42"
    assert pr_data["patch_mode"] == "source_patch"
    assert pr_data["target_file"] == "requirements.txt"
    assert "requests>=2.32.2" in recorded_puts[0]["decoded"]
    assert pr_data["finding"]["remediation_pr_number"] == 42
    assert pr_data["finding"]["remediation_pr_url"] == pr_data["pr_url"]

    # Finding serialization preserves PR link on reload
    findings_resp = client.get(f"/workspace/scans/{scan_id}/findings")
    assert findings_resp.status_code == 200
    items = {item["id"]: item for item in findings_resp.json()["items"]}
    assert items[sca_id]["remediation_pr_url"] == "https://github.com/sec-owner/pr-live-repo/pull/42"
    assert items[sca_id]["remediation_pr_number"] == 42
    assert items[sca_id]["remediation_branch"] == pr_data["branch_name"]

    # Non-code DAST finding falls back cleanly to tracked .veritas/remediations/*.md PR
    dast_resp = client.post(f"/workspace/findings/{dast_id}/fix-pr")
    assert dast_resp.status_code == 200, dast_resp.text
    dast_data = dast_resp.json()
    assert dast_data["pr_number"] == 43
    assert dast_data["patch_mode"] == "remediation_plan"
    assert dast_data["target_file"].startswith(".veritas/remediations/")
    assert "## Automated Security Remediation Plan" in recorded_puts[1]["decoded"]
