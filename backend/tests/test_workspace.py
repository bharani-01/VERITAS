from datetime import timedelta
import json
import os
from unittest.mock import MagicMock, patch

os.environ["APP_ENV"] = "test"
os.environ["SESSION_COOKIE_SECURE"] = "false"
os.environ["VERITAS_BOOTSTRAP_ADMIN_EMAIL"] = "admin@veritas.example"
os.environ["VERITAS_BOOTSTRAP_ADMIN_PASSWORD"] = "bootstrap-password-123"
os.environ["VERITAS_BOOTSTRAP_ADMIN_NAME"] = "Bootstrap Admin"
os.environ["TOKEN_ENCRYPTION_SECRET"] = "test-token-encryption-secret"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool

from app import main
from app.core import database as db
from app.core.crypto import encrypt_secret
from app.core.rate_limit import rate_limiter
from app.models import AuditEvent
from app.services.store_identity import (
    get_active_github_connection,
    get_user_by_email,
    upsert_github_connection,
)
from app.services.store_projects import append_project_repo_link
from app.services.store_scans import (
    append_scan_state,
    create_finding_occurrence,
    get_scan,
    list_suppressions,
)
from app.services.tokens import issue_token


def fresh_client():
    rate_limiter.events.clear()
    db.engine.dispose()
    db.DATABASE_URL = "sqlite:///:memory:"
    db.engine = create_engine(
        db.DATABASE_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    db.SessionLocal.configure(bind=db.engine)
    main.engine = db.engine
    main.SessionLocal = db.SessionLocal
    main.DATABASE_URL = db.DATABASE_URL
    return TestClient(main.app)


def _activate_student(client: TestClient) -> str:
    signup = client.post(
        "/auth/signup",
        json={"display_name": "Student One", "email": "student@example.com", "password": "a-secure-password-123"},
    )
    assert signup.status_code == 202
    with db.SessionLocal() as session:
        user = get_user_by_email(session, "student@example.com")
        assert user is not None
        verification = issue_token(session, user, "verification")
        user_id = user.id
        session.commit()
    assert client.post("/auth/verify-email", json={"token": verification}).status_code == 200
    assert client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"}).status_code == 200
    assert client.post(f"/admin/users/{user_id}/approve").status_code == 200
    client.post("/auth/logout")
    assert client.post("/auth/login", json={"email": "student@example.com", "password": "a-secure-password-123"}).status_code == 200
    return user_id


def test_project_crud_and_scan_lifecycle():
    with fresh_client() as client:
        owner_id = _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Alpha", "description": "First project"})
        assert created.status_code == 201
        project_id = created.json()["project"]["id"]
        listed = client.get("/workspace/projects")
        assert listed.status_code == 200
        assert len(listed.json()["items"]) == 1
        scan = client.post(
            f"/workspace/projects/{project_id}/scans",
            json={"target": "example.test", "scan_mode": "rules_only"},
        )
        assert scan.status_code == 201
        body = scan.json()["scan"]
        assert body["status"] == "completed"
        assert body["summary"]["findings_count"] == 0
        assert body["summary"]["scan_mode"] == "rules_only"
        assert "engines" in body["summary"]
        findings = client.get(f"/workspace/scans/{body['id']}/findings")
        assert findings.status_code == 200
        assert findings.json()["items"] == []
        dash = client.get("/workspace/dashboard")
        assert dash.status_code == 200
        assert dash.json()["totals"]["projects"] == 1
        assert len(dash.json()["recent_scans"]) == 1
        charts = dash.json().get("charts") or {}
        assert "runs" in charts
        assert "open_by_severity" in charts
        assert "scan_outcomes" in charts

        # Verify Open Findings reflects ONLY the latest finished scan per project, not historical sums.
        from app.services.store_scans import (
            append_scan_state,
            create_finding_occurrence,
            create_scan as create_scan_v2,
        )

        with db.SessionLocal() as session:
            old_scan = create_scan_v2(
                session,
                project_id=project_id,
                created_by_user_id=owner_id,
                target="example.test",
                source="manual",
                status="completed",
                security_level="strict",
                scan_mode="rules_only",
                eta_seconds=0,
            )
            append_scan_state(
                session,
                old_scan.id,
                status="completed",
                finished_at=old_scan.created_at,
                findings_count=3,
                commit=False,
            )
            for i in range(3):
                create_finding_occurrence(
                    session,
                    scan_id=old_scan.id,
                    engine="semgrep",
                    vuln_family="sqli",
                    severity="high",
                    title=f"Older finding {i}",
                    risk_score=7.5,
                    status="open",
                    fingerprint=f"old-{i}",
                )
            new_scan = create_scan_v2(
                session,
                project_id=project_id,
                created_by_user_id=owner_id,
                target="example.test",
                source="manual",
                status="completed",
                security_level="strict",
                scan_mode="rules_only",
                eta_seconds=0,
            )
            append_scan_state(
                session,
                new_scan.id,
                status="completed",
                finished_at=new_scan.created_at + timedelta(seconds=10),
                findings_count=1,
                commit=False,
            )
            create_finding_occurrence(
                session,
                scan_id=new_scan.id,
                engine="semgrep",
                vuln_family="sqli",
                severity="critical",
                title="Latest open finding",
                risk_score=9.5,
                status="open",
                fingerprint="latest-0",
            )
            session.commit()

        dash_after = client.get("/workspace/dashboard").json()
        assert dash_after["totals"]["open_findings"] == 1
        assert sum((dash_after.get("charts") or {}).get("open_by_severity", {}).values()) == 1

        client.post("/auth/logout")
        assert client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"}).status_code == 200
        audit = client.get("/admin/audit-events?category=workspace&page_size=50")
        assert audit.status_code == 200
        actions = {item["action"] for item in audit.json()["items"]}
        assert "project_created" in actions
        assert "scan_started" in actions
        with db.SessionLocal() as session:
            assert session.scalar(select(AuditEvent).where(AuditEvent.action == "project_created")) is not None


def test_project_ownership_isolation():
    with fresh_client() as client:
        owner_id = _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Private"})
        project_id = created.json()["project"]["id"]
        client.post("/auth/logout")

        client.post(
            "/auth/signup",
            json={"display_name": "Other", "email": "other@example.com", "password": "a-secure-password-123"},
        )
        with db.SessionLocal() as session:
            other = get_user_by_email(session, "other@example.com")
            token = issue_token(session, other, "verification")
            other_id = other.id
            session.commit()
        client.post("/auth/verify-email", json={"token": token})
        client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"})
        client.post(f"/admin/users/{other_id}/approve")
        client.post("/auth/logout")
        assert (
            client.post("/auth/login", json={"email": "other@example.com", "password": "a-secure-password-123"}).status_code
            == 200
        )
        assert client.get(f"/workspace/projects/{project_id}").status_code == 404
        assert client.post(f"/workspace/projects/{project_id}/scans", json={"target": "x"}).status_code == 404
        assert owner_id != other_id


def test_github_foreign_repo_rejected():
    with fresh_client() as client:
        user_id = _activate_student(client)
        with db.SessionLocal() as session:
            upsert_github_connection(
                session,
                user_id,
                github_user_id=1001,
                github_login="studentgh",
                avatar_url=None,
                token_encrypted=encrypt_secret("fake-token"),
                scopes="repo",
                commit=True,
            )

        foreign = {
            "id": 999,
            "full_name": "someoneelse/secret",
            "name": "secret",
            "private": True,
            "default_branch": "main",
            "html_url": "https://github.com/someoneelse/secret",
            "description": "",
            "owner": {"id": 42, "login": "someoneelse"},
        }
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = foreign

        with patch("app.services.github.httpx.Client") as client_cls:
            instance = client_cls.return_value.__enter__.return_value
            instance.get.return_value = mock_resp
            res = client.post(
                "/workspace/projects",
                json={"name": "Hijack", "github_repo_id": 999},
            )
        assert res.status_code == 400
        assert "owned by your connected GitHub" in res.json()["detail"]
        client.post("/auth/logout")
        assert client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"}).status_code == 200
        audit = client.get("/admin/audit-events?action=github_repo_rejected")
        assert audit.status_code == 200
        assert any(item["action"] == "github_repo_rejected" for item in audit.json()["items"])


def test_github_owned_repo_accepted():
    with fresh_client() as client:
        user_id = _activate_student(client)
        with db.SessionLocal() as session:
            upsert_github_connection(
                session,
                user_id,
                github_user_id=1001,
                github_login="studentgh",
                avatar_url=None,
                token_encrypted=encrypt_secret("fake-token"),
                scopes="repo",
                commit=True,
            )

        owned = {
            "id": 55,
            "full_name": "studentgh/app",
            "name": "app",
            "private": False,
            "default_branch": "main",
            "html_url": "https://github.com/studentgh/app",
            "description": "mine",
            "owner": {"id": 1001, "login": "studentgh"},
        }
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = owned

        with patch("app.services.github.httpx.Client") as client_cls:
            instance = client_cls.return_value.__enter__.return_value
            instance.get.return_value = mock_resp
            res = client.post(
                "/workspace/projects",
                json={"name": "From GH", "github_repo_id": 55},
            )
        assert res.status_code == 201
        project = res.json()["project"]
        assert project["github_repo_full_name"] == "studentgh/app"
        assert project["github_repo_id"] == 55


def test_github_disconnect_clears_active_connection():
    with fresh_client() as client:
        user_id = _activate_student(client)
        with db.SessionLocal() as session:
            upsert_github_connection(
                session,
                user_id,
                github_user_id=1001,
                github_login="studentgh",
                avatar_url=None,
                token_encrypted=encrypt_secret("fake-token"),
                scopes="repo",
                commit=True,
            )
        status = client.get("/workspace/github/status")
        assert status.json()["connected"] is True
        assert client.post("/workspace/github/disconnect").status_code == 200
        status2 = client.get("/workspace/github/status")
        assert status2.json()["connected"] is False
        assert client.get("/workspace/github/repos").status_code == 400
        assert client.get("/workspace/github/repos/123/refs").status_code == 400


def test_finding_status_patch_authz_and_suppress():
    with fresh_client() as client:
        user_id = _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Findings", "description": ""})
        assert created.status_code == 201
        project_id = created.json()["project"]["id"]
        scan = client.post(
            f"/workspace/projects/{project_id}/scans",
            json={"target": "example.test", "scan_mode": "rules_only"},
        )
        assert scan.status_code == 201
        scan_id = scan.json()["scan"]["id"]

        from app.services.engines.normalize import finding_fingerprint

        fp = finding_fingerprint(
            engine="semgrep",
            rule_id="test.rule",
            file_path="app.py",
            line_start=10,
            title="Test finding",
        )
        with db.SessionLocal() as session:
            finding = create_finding_occurrence(
                session,
                scan_id=scan_id,
                engine="semgrep",
                rule_id="test.rule",
                vuln_family="other",
                severity="high",
                title="Test finding",
                file_path="app.py",
                line_start=10,
                risk_score=8.0,
                status="open",
                fingerprint=fp,
                commit=True,
            )
            finding_id = finding.id

        patched = client.patch(f"/workspace/findings/{finding_id}", json={"status": "triage"})
        assert patched.status_code == 200
        assert patched.json()["finding"]["status"] == "triage"

        bad = client.patch(f"/workspace/findings/{finding_id}", json={"status": "nope"})
        assert bad.status_code == 400

        suppressed = client.post(
            f"/workspace/findings/{finding_id}/suppress",
            json={"reason": "noise"},
        )
        assert suppressed.status_code == 200
        assert suppressed.json()["finding"]["status"] == "false_positive"

        # Second scan should auto-mark matching fingerprint as false_positive
        with patch("app.services.projects.run_scan_job") as mock_run:
            def _fake_job(sid: str):
                with db.SessionLocal() as session:
                    scan_row = get_scan(session, sid)
                    assert scan_row is not None
                    suppressed_fps = {row.fingerprint for row in list_suppressions(session, project_id)}
                    create_finding_occurrence(
                        session,
                        scan_id=sid,
                        engine="semgrep",
                        rule_id="test.rule",
                        vuln_family="other",
                        severity="high",
                        title="Test finding",
                        file_path="app.py",
                        line_start=10,
                        risk_score=8.0,
                        status="false_positive" if fp in suppressed_fps else "open",
                        fingerprint=fp,
                        commit=False,
                    )
                    append_scan_state(session, sid, status="completed", commit=True)

            mock_run.side_effect = _fake_job
            scan2 = client.post(
                f"/workspace/projects/{project_id}/scans",
                json={"target": "example.test", "scan_mode": "rules_only"},
            )
            assert scan2.status_code == 201

        items = client.get(f"/workspace/scans/{scan2.json()['scan']['id']}/findings")
        assert items.status_code == 200
        assert items.json()["items"][0]["status"] == "false_positive"

        # Authz: logout → cannot patch
        client.post("/auth/logout")
        denied = client.patch(f"/workspace/findings/{finding_id}", json={"status": "fixed"})
        assert denied.status_code in {401, 403}
        _ = user_id


def test_cancel_queued_scan():
    with fresh_client() as client:
        _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Cancel", "description": ""})
        project_id = created.json()["project"]["id"]

        with patch("app.services.projects.run_scan_job"):
            scan = client.post(
                f"/workspace/projects/{project_id}/scans",
                json={"target": "example.test", "scan_mode": "rules_only"},
            )
            assert scan.status_code == 201
            scan_id = scan.json()["scan"]["id"]
            with db.SessionLocal() as session:
                row = get_scan(session, scan_id)
                assert row is not None
                append_scan_state(session, scan_id, status="queued", commit=True)

            cancelled = client.post(f"/workspace/scans/{scan_id}/cancel")
            assert cancelled.status_code == 200
            assert cancelled.json()["scan"]["status"] == "cancelled"

        done = client.post(
            f"/workspace/projects/{project_id}/scans",
            json={"target": "example.test", "scan_mode": "rules_only"},
        )
        assert done.status_code == 201
        assert client.post(f"/workspace/scans/{done.json()['scan']['id']}/cancel").status_code == 400


def test_compare_scans_and_fingerprint():
    with fresh_client() as client:
        _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Compare", "description": ""})
        project_id = created.json()["project"]["id"]
        a = client.post(
            f"/workspace/projects/{project_id}/scans",
            json={"target": "example.test", "scan_mode": "rules_only"},
        ).json()["scan"]["id"]
        b = client.post(
            f"/workspace/projects/{project_id}/scans",
            json={"target": "example.test", "scan_mode": "rules_only"},
        ).json()["scan"]["id"]

        from app.services.engines.normalize import finding_fingerprint

        with db.SessionLocal() as session:
            fp_shared = finding_fingerprint(
                engine="gitleaks", rule_id="aws", file_path="x.env", line_start=1, title="AWS key"
            )
            fp_only_b = finding_fingerprint(
                engine="osv", rule_id="CVE-1", file_path="req.txt", line_start=2, title="CVE"
            )
            create_finding_occurrence(
                session,
                scan_id=a,
                engine="gitleaks",
                rule_id="aws",
                vuln_family="secrets",
                severity="critical",
                title="AWS key",
                file_path="x.env",
                line_start=1,
                risk_score=9.5,
                fingerprint=fp_shared,
                commit=False,
            )
            create_finding_occurrence(
                session,
                scan_id=b,
                engine="gitleaks",
                rule_id="aws",
                vuln_family="secrets",
                severity="critical",
                title="AWS key",
                file_path="x.env",
                line_start=1,
                risk_score=9.5,
                fingerprint=fp_shared,
                commit=False,
            )
            create_finding_occurrence(
                session,
                scan_id=b,
                engine="osv",
                rule_id="CVE-1",
                vuln_family="sca",
                severity="high",
                title="CVE",
                file_path="req.txt",
                line_start=2,
                risk_score=8.0,
                fingerprint=fp_only_b,
                commit=False,
            )
            session.commit()

        cmp = client.get(f"/workspace/projects/{project_id}/scans/compare?a={a}&b={b}")
        assert cmp.status_code == 200
        body = cmp.json()
        assert body["counts"]["added"] == 1
        assert body["counts"]["removed"] == 0
        assert body["counts"]["unchanged"] == 1


def test_scan_rate_limit_enforced_outside_test_env():
    with fresh_client() as client:
        _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Quota", "description": ""})
        project_id = created.json()["project"]["id"]
        with patch("app.services.projects.APP_ENV", "development"):
            with patch("app.services.projects.SCAN_CONCURRENT_LIMIT", 1):
                with patch("app.services.projects.enqueue_scan"):
                    with patch("app.services.projects.run_scan_job"):
                        first = client.post(
                            f"/workspace/projects/{project_id}/scans",
                            json={"target": "example.test", "scan_mode": "rules_only"},
                        )
                        assert first.status_code == 201
                        with db.SessionLocal() as session:
                            append_scan_state(session, first.json()["scan"]["id"], status="running", commit=True)
                        second = client.post(
                            f"/workspace/projects/{project_id}/scans",
                            json={"target": "example.test", "scan_mode": "rules_only"},
                        )
                        assert second.status_code == 429


def test_groq_triage_fail_open():
    from app.services.ai_triage import triage_findings
    from app.services.engines.normalize import NormalizedFinding

    findings = [
        NormalizedFinding(engine="semgrep", title="SQLi", severity="high", file_path="a.py", line_start=1),
    ]
    with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_test"}, clear=False):
        with patch("app.services.ai_triage.httpx.Client") as client_cls:
            client_cls.return_value.__enter__.return_value.post.side_effect = Exception("boom")
            result = triage_findings(findings)
    assert result["status"] == "failed_open"
    assert result["triaged"] == 0


def test_git_refs_403_does_not_mark_needs_reauth():
    with fresh_client() as client:
        user_id = _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Refs", "description": ""})
        project_id = created.json()["project"]["id"]
        with db.SessionLocal() as session:
            upsert_github_connection(
                session,
                user_id,
                github_user_id=1,
                github_login="tester",
                token_encrypted=encrypt_secret("tok"),
                scopes="repo",
                needs_reauth=False,
                commit=False,
            )
            append_project_repo_link(
                session,
                project_id,
                actor_user_id=user_id,
                github_repo_full_name="tester/demo",
                github_repo_id=99,
                commit=True,
            )

        mock_resp = MagicMock()
        mock_resp.status_code = 403
        mock_resp.raise_for_status = MagicMock()
        with patch("app.services.github.httpx.Client") as client_cls:
            client_cls.return_value.__enter__.return_value.get.return_value = mock_resp
            res = client.get(f"/workspace/projects/{project_id}/git-refs")
            assert res.status_code == 429

        with db.SessionLocal() as session:
            conn = get_active_github_connection(session, user_id)
            assert conn is not None
            assert conn.needs_reauth is False




def test_github_webhook_signature_and_push_scan(tmp_path):
    import hashlib
    import hmac
    import json

    with fresh_client() as client:
        user_id = _activate_student(client)
        created = client.post(
            "/workspace/projects",
            json={"name": "Hook", "description": "", "github_repo_id": None},
        )
        project_id = created.json()["project"]["id"]
        secret = "webhook-test-secret"

        with db.SessionLocal() as session:
            append_project_repo_link(
                session,
                project_id,
                actor_user_id=user_id,
                github_repo_id=4242,
                github_repo_full_name="tester/hook",
                github_default_branch="main",
                auto_scan_on_push=True,
                github_webhook_secret=encrypt_secret(secret),
                github_webhook_id=1,
                commit=True,
            )

        payload = {
            "ref": "refs/heads/main",
            "after": "abc123def456abc123def456abc123def456abcd",
            "repository": {"id": 4242, "default_branch": "main", "full_name": "tester/hook"},
            "head_commit": {"id": "abc123def456abc123def456abc123def456abcd", "message": "feat", "author": {"name": "Dev"}},
        }
        body = json.dumps(payload).encode()
        bad = client.post(
            "/webhooks/github",
            content=body,
            headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=dead"},
        )
        assert bad.status_code == 401

        sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        with patch("app.services.projects.run_scan_job"):
            ok = client.post(
                "/webhooks/github",
                content=body,
                headers={
                    "Content-Type": "application/json",
                    "X-GitHub-Event": "push",
                    "X-Hub-Signature-256": sig,
                    "X-GitHub-Delivery": "del-1",
                },
            )
        assert ok.status_code == 200
        scan_id = ok.json().get("scan_id")
        assert scan_id

        with db.SessionLocal() as session:
            scan = get_scan(session, scan_id)
            assert scan is not None
            assert scan.source == "github_push"
            assert scan.target == "tester/hook"
            assert scan.ref == "main"
            assert scan.commit_sha == "abc123def456abc123def456abc123def456abcd"

        with patch("app.services.scan_runner.clone_project_repo") as mock_clone:
            mock_clone.return_value = (
                str(tmp_path),
                {
                    "commit_sha": "abc123def456abc123def456abc123def456abcd",
                    "commit_short": "abc123d",
                    "commit_message": "feat",
                    "commit_author": "Dev",
                    "history": [],
                },
            )
            from app.services.scan_runner import run_scan_job
            run_scan_job(scan_id)
            assert mock_clone.called
            with db.SessionLocal() as session:
                scan = get_scan(session, scan_id)
                assert scan is not None
                assert scan.status in ("completed", "failed")
                summary = scan.summary or json.loads(scan.summary_json or "{}")
                assert not any(e.get("engine") == "clone" and "manual target" in e.get("skipped", "") for e in summary.get("engines", []))

        # Other branch ignored
        other = dict(payload)
        other["ref"] = "refs/heads/feature"
        other_body = json.dumps(other).encode()
        other_sig = "sha256=" + hmac.new(secret.encode(), other_body, hashlib.sha256).hexdigest()
        skipped = client.post(
            "/webhooks/github",
            content=other_body,
            headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-Hub-Signature-256": other_sig},
        )
        assert skipped.status_code == 200
        assert skipped.json().get("skipped") == "not_watched_branch"
        _ = user_id


def test_scan_create_accepts_quality_options():
    with fresh_client() as client:
        _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "Quality", "description": ""})
        project_id = created.json()["project"]["id"]
        with patch("app.services.projects.run_scan_job"):
            with patch("app.services.projects.enqueue_scan"):
                res = client.post(
                    f"/workspace/projects/{project_id}/scans",
                    json={
                        "target": "example.test",
                        "scan_mode": "rules_plus_ai",
                        "security_level": "strict",
                        "engines": ["gitleaks", "semgrep"],
                        "path_excludes": ["node_modules/**", "vendor/**"],
                        "fail_severity": "high",
                    },
                )
        assert res.status_code == 201
        scan = res.json()["scan"]
        assert scan["security_level"] == "strict"
        assert scan["scan_mode"] == "rules_plus_ai"
        opts = scan.get("options") or {}
        assert "gitleaks" in opts.get("engines", [])
        assert "semgrep" in opts.get("engines", [])
        assert "osv" not in opts.get("engines", [])
        assert opts.get("fail_severity") == "high"
        assert "code_review" not in opts
        assert "node_modules/**" in (opts.get("path_excludes") or [])

        bad = client.post(
            f"/workspace/projects/{project_id}/scans",
            json={"engines": [], "fail_severity": "ultra"},
        )
        assert bad.status_code == 400


def test_security_ai_uses_groq_only():
    from app.services.security_ai import analyze_http_security

    with patch.dict(
        os.environ,
        {"GROQ_API_KEY": "", "AI_API_KEY": "", "OPENROUTER_API_KEY": "sk-or-unused"},
        clear=False,
    ):
        with patch("app.services.security_ai.GROQ_API_KEY", ""), patch("app.services.security_ai.reload_env"):
            res = analyze_http_security({"request_count": 10, "by_classification": {}})
    assert res["status"] == "skipped_no_key"
    assert "GROQ_API_KEY" in res["summary"]
    assert "OPENROUTER" not in res["summary"]


def _fake_sse_stream(lines: list[str], *, status_code: int = 200, error_text: str = ""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {"content-type": "text/event-stream"}
    resp.read.return_value = error_text.encode("utf-8")
    resp.iter_lines.return_value = iter(lines)
    cm = MagicMock()
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = False
    return cm


def _sse_data(payload: dict) -> str:
    return f"data: {json.dumps(payload)}"


def test_ai_tools_full_corpus_pagination_and_sanitizer():
    from app.services.ai_tools import ListFindingsArgs, ScanFindingToolbox
    from app.services.engines.normalize import NormalizedFinding

    findings = []
    for i in range(65):
        engine = ["semgrep", "gitleaks", "trivy", "checkov"][i % 4]
        sev = ["critical", "high", "medium", "low"][i % 4]
        findings.append(
            NormalizedFinding(
                engine=engine,
                title=f"{engine} flagged issue #{i + 1}",
                severity=sev,
                vuln_family="sast" if engine == "semgrep" else "other",
                cwe=f"CWE-{79 + (i % 5)}",
                file_path=f"src/mod_{i % 6}/file_{i}.py",
                line_start=10 + i,
                message=f"OpenRouter / Groq test note: {engine} detected vulnerability {i + 1}.",
                raw={"effective_priority_score": float(65 - i), "is_kev": i == 0, "cve_id": "CVE-2026-0001" if i == 0 else None},
            )
        )

    tb = ScanFindingToolbox(findings, project_name="FullScan", target="org/app")
    stats = tb.overview_stats()
    assert stats["total_findings"] == 65
    assert stats["total_pages"] == 3
    assert len(stats["kev_highlights"]) == 1

    # Walk all pages cleanly (0, 25, 50)
    p1 = tb.list_findings_page(ListFindingsArgs(offset=0, limit=25))
    p2 = tb.list_findings_page(ListFindingsArgs(offset=25, limit=25))
    p3 = tb.list_findings_page(ListFindingsArgs(offset=50, limit=25))
    assert len(p1["items"]) == 25 and p1["has_more"] is True
    assert len(p2["items"]) == 25 and p2["has_more"] is True
    assert len(p3["items"]) == 15 and p3["has_more"] is False
    assert p3["inspected_total"] == 65

    # Confirm third-party vendor words are stripped from tool outputs
    serialized = json.dumps(p1) + json.dumps(tb.cluster_digests())
    for banned in ("semgrep", "gitleaks", "trivy", "openrouter", "groq"):
        assert banned not in serialized.lower()

    # Save remediation & verify Pydantic validation error recovery
    out_ok, meta_ok = tb.execute_tool(
        "save_finding_remediations",
        json.dumps({"items": [{"finding_id": "F1", "steps": ["Upgrade vulnerable package cleanly."]}]}),
    )
    assert meta_ok["saved_fixes"] == 1
    assert json.loads(out_ok)["saved_count"] == 1
    assert tb.ranked[0].raw["ai_fix_steps"] == ["Upgrade vulnerable package cleanly."]
    assert tb.countermeasures[0] == ["Upgrade vulnerable package cleanly."]

    out_bad, meta_bad = tb.execute_tool("save_finding_remediations", "{not-json")
    assert meta_bad["error"] is True
    assert "error" in json.loads(out_bad)


def test_ai_report_large_scan_map_reduce_and_plain_fallback():
    from app.services.ai_report import generate_final_report
    from app.services.engines.normalize import NormalizedFinding

    findings = [
        NormalizedFinding(
            engine="semgrep" if i % 2 == 0 else "checkov",
            title=f"Large repo pattern #{i + 1}",
            severity="high" if i < 20 else "medium",
            cwe=f"CWE-{200 + (i % 4)}",
            file_path=f"services/svc_{i % 5}/handler_{i}.py",
            line_start=i + 1,
            message="Security posture issue across module.",
            raw={"effective_priority_score": float(200 - i)},
        )
        for i in range(165)
    ]

    def _side_effect(method, url, **kwargs):
        model = kwargs["json"]["model"]
        msgs = kwargs["json"]["messages"]
        has_tools = "tools" in kwargs["json"]
        # Simulate Map batch summaries succeeding (no tools), tool-capable route failing 429, and plain fallback succeeding!
        if not has_tools and len(msgs) >= 2 and "batch" in msgs[1]["content"]:
            return _fake_sse_stream(
                [_sse_data({"model": model, "choices": [{"delta": {"content": "- Cluster digest: high/medium service issues."}, "finish_reason": "stop"}]}), "data: [DONE]"]
            )
        if has_tools:
            return _fake_sse_stream([], status_code=429, error_text="rate limited")
        return _fake_sse_stream(
            [
                _sse_data({"model": "openrouter/free", "choices": [{"delta": {"content": "# VERITAS Scan Executive Summary\n\nCovered all 165 findings."}, "finish_reason": "stop"}]}),
                "data: [DONE]",
            ]
        )

    mock_client = MagicMock()
    mock_client.__enter__.return_value.stream.side_effect = _side_effect
    events: list[dict] = []

    with patch.dict(
        os.environ,
        {"GROQ_API_KEY": "", "AI_API_KEY": "", "OPENROUTER_API_KEY": "sk-or-test-key"},
        clear=False,
    ):
        with (
            patch("app.services.ai_report.GROQ_API_KEY", ""),
            patch("app.services.ai_report.OPENROUTER_API_KEY", "sk-or-test-key"),
            patch("app.services.ai_report.reload_env"),
            patch("app.services.ai_report.httpx.Client", return_value=mock_client),
        ):
            res = generate_final_report(
                findings,
                project_name="MegaRepo",
                target="org/mega",
                on_event=events.append,
            )

    assert res["status"] == "ok"
    assert res["findings_in_report"] == 165
    assert "Covered all 165 findings" in (res["report_markdown"] or "")
    assert any(e.get("stage") == "map_clusters" for e in events if e.get("event") == "status")
    assert any(e.get("stage") == "fallback" for e in events if e.get("event") == "status")


def test_ai_report_continues_when_finish_reason_is_length():
    from app.services.ai_report import generate_final_report
    from app.services.engines.normalize import NormalizedFinding

    finding = NormalizedFinding(
        engine="gitleaks",
        title="Hardcoded API token",
        severity="critical",
        file_path="settings.py",
        line_start=5,
        message="Rotate token immediately.",
    )

    turn_truncated = _fake_sse_stream(
        [
            _sse_data({"model": "meta/muse-ember-1.1:free", "choices": [{"delta": {"content": "# VERITAS Scan Executive Summary\n\n## Prioritized Fix Roadmap\n\n- **P1**: Rotate/red"}, "finish_reason": "length"}]}),
            "data: [DONE]",
        ]
    )
    turn_continued = _fake_sse_stream(
        [
            _sse_data({"model": "meta/muse-ember-1.1:free", "choices": [{"delta": {"content": "act all exposed credentials cleanly."}, "finish_reason": "stop"}]}),
            "data: [DONE]",
        ]
    )
    mock_client = MagicMock()
    mock_client.__enter__.return_value.stream.side_effect = [turn_truncated, turn_continued]
    events: list[dict] = []

    with patch.dict(
        os.environ,
        {"GROQ_API_KEY": "", "AI_API_KEY": "", "OPENROUTER_API_KEY": "sk-or-test-key"},
        clear=False,
    ):
        with (
            patch("app.services.ai_report.GROQ_API_KEY", ""),
            patch("app.services.ai_report.OPENROUTER_API_KEY", "sk-or-test-key"),
            patch("app.services.ai_report.reload_env"),
            patch("app.services.ai_report.httpx.Client", return_value=mock_client),
        ):
            res = generate_final_report(
                [finding],
                project_name="TruncCheck",
                target="org/trunc",
                on_event=events.append,
            )

    calls = mock_client.__enter__.return_value.stream.call_args_list
    assert len(calls) == 2
    assert calls[0].kwargs["json"]["max_tokens"] >= 6000
    assert calls[1].kwargs["json"]["tool_choice"] == "none"
    assert res["status"] == "ok"
    assert "- **P1**: Rotate/redact all exposed credentials cleanly." in (res["report_markdown"] or "")
    assert not any(e.get("reset") for e in events if e.get("event") == "delta" and e is not events[-1])


def test_ai_report_uses_groq_primary_and_openrouter_fallback():
    from app.services.ai_report import generate_final_report
    from app.services.engines.normalize import NormalizedFinding

    finding = NormalizedFinding(
        engine="semgrep",
        title="SQL injection",
        severity="high",
        file_path="app.py",
        line_start=12,
        message="Use parameterized SQL",
    )

    tool_turn_sse = [
        ": OPENROUTER PROCESSING",
        "",
        _sse_data({"model": "nvidia/nemotron-3.5-super-vl:free", "choices": [{"delta": {"reasoning": "Inspecting top issue..."}}]}),
        _sse_data(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {"index": 0, "id": "call_1", "function": {"name": "save_finding_", "arguments": '{"items":[{"finding_id":"F1",'}}
                            ]
                        }
                    }
                ]
            }
        ),
        _sse_data(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {"index": 0, "function": {"name": "remediations", "arguments": '"steps":["Bind SQL parameters cleanly."]}] }'}}
                            ]
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            }
        ),
        "data: [DONE]",
    ]
    markdown_turn_sse = [
        ": OPENROUTER PROCESSING",
        _sse_data({"model": "nvidia/nemotron-3.5-super-vl:free", "choices": [{"delta": {"content": "# VERITAS Scan "}}]}),
        _sse_data({"choices": [{"delta": {"content": "Executive Summary\n\n## Prioritized Fixes\n\n- **P1**: "}}]}),
        _sse_data({"choices": [{"delta": {"content": "Bind SQL parameters cleanly."}, "finish_reason": "stop"}]}),
        "data: [DONE]",
    ]

    # 1. Neither key configured -> skipped_no_key
    with patch.dict(
        os.environ,
        {"GROQ_API_KEY": "", "AI_API_KEY": "", "OPENROUTER_API_KEY": ""},
        clear=False,
    ):
        with (
            patch("app.services.ai_report.GROQ_API_KEY", ""),
            patch("app.services.ai_report.OPENROUTER_API_KEY", ""),
            patch("app.services.ai_report.reload_env"),
        ):
            res_none = generate_final_report([finding], project_name="Demo", target="demo/repo")
    assert res_none["status"] == "skipped_no_key"

    # 2. Only OPENROUTER_API_KEY configured -> 429 fails over from muse-ember to nemotron, streams tools + tokens
    events: list[dict] = []
    failover_client = MagicMock()
    failover_client.__enter__.return_value.stream.side_effect = [
        _fake_sse_stream([], status_code=429, error_text="rate limited"),
        _fake_sse_stream(tool_turn_sse),
        _fake_sse_stream(markdown_turn_sse),
    ]

    with patch.dict(
        os.environ,
        {
            "GROQ_API_KEY": "",
            "AI_API_KEY": "",
            "OPENROUTER_API_KEY": "sk-or-test-key",
            "OPENROUTER_REPORT_MODEL": "",
        },
        clear=False,
    ):
        with (
            patch("app.services.ai_report.GROQ_API_KEY", ""),
            patch("app.services.ai_report.OPENROUTER_API_KEY", "sk-or-test-key"),
            patch("app.services.ai_report.reload_env"),
            patch("app.services.ai_report.httpx.Client", return_value=failover_client) as client_cls,
        ):
            res_or = generate_final_report(
                [finding],
                project_name="Demo",
                target="demo/repo",
                on_event=events.append,
            )
            stream_calls = failover_client.__enter__.return_value.stream.call_args_list
            assert client_cls.called
            assert len(stream_calls) == 3
            assert stream_calls[0].kwargs["json"]["model"] == "meta/muse-ember-1.1:free"
            assert stream_calls[1].kwargs["json"]["model"] == "nvidia/nemotron-3.5-super-vl:free"
            assert stream_calls[1].kwargs["json"]["stream"] is True
            assert all(c.kwargs["json"]["model"] != "openrouter/free" for c in stream_calls)
            called_url = stream_calls[1].args[1]
    assert res_or["status"] == "ok"
    assert res_or["provider"] == "openrouter"
    assert "openrouter.ai" in called_url
    assert "# VERITAS Scan Executive Summary" in (res_or["report_markdown"] or "")
    assert res_or["countermeasures"].get(0) == ["Bind SQL parameters cleanly."]
    delta_chunks = [e["chunk"] for e in events if e.get("event") == "delta" and e.get("chunk")]
    assert len(delta_chunks) >= 2
    assert any(e.get("tool_name") == "save_finding_remediations" for e in events if e.get("event") == "status")

    # 3. GROQ_API_KEY takes precedence when both keys exist
    groq_client = MagicMock()
    groq_client.__enter__.return_value.stream.return_value = _fake_sse_stream(
        [
            _sse_data({"model": "openai/gpt-oss-120b", "choices": [{"delta": {"content": "# VERITAS Scan Executive Summary\n\n- **P1**: Parameterize queries."}, "finish_reason": "stop"}]}),
            "data: [DONE]",
        ]
    )
    with patch.dict(
        os.environ,
        {"GROQ_API_KEY": "gsk-primary", "OPENROUTER_API_KEY": "sk-or-test-key"},
        clear=False,
    ):
        with (
            patch("app.services.ai_report.GROQ_API_KEY", "gsk-primary"),
            patch("app.services.ai_report.OPENROUTER_API_KEY", "sk-or-test-key"),
            patch("app.services.ai_report.reload_env"),
            patch("app.services.ai_report.httpx.Client", return_value=groq_client),
        ):
            res_groq = generate_final_report([finding], project_name="Demo", target="demo/repo")
            called_groq_url = groq_client.__enter__.return_value.stream.call_args.args[1]
    assert res_groq["status"] == "ok"
    assert res_groq["provider"] == "groq"
    assert "api.groq.com" in called_groq_url


def test_generate_scan_ai_summary_endpoint():
    with fresh_client() as client:
        _activate_student(client)
        created = client.post("/workspace/projects", json={"name": "ReportAI", "description": ""})
        project_id = created.json()["project"]["id"]
        with patch("app.services.projects.run_scan_job"):
            with patch("app.services.projects.enqueue_scan"):
                sc = client.post(
                    f"/workspace/projects/{project_id}/scans",
                    json={"target": "example/repo", "scan_mode": "rules_only"},
                )
        scan_id = sc.json()["scan"]["id"]

        with db.SessionLocal() as session:
            append_scan_state(
                session,
                scan_id,
                status="completed",
                summary={"findings_count": 1, "ai_status": "skipped", "ai_report": None},
                commit=False,
            )
            create_finding_occurrence(
                session,
                scan_id=scan_id,
                engine="semgrep",
                rule_id="sqli",
                vuln_family="sqli",
                severity="high",
                title="SQL injection risk",
                message="Parameterized query required",
                file_path="api.py",
                line_start=20,
                risk_score=8.0,
                commit=False,
            )
            session.commit()

        # Without keys -> 503 clear message
        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "", "AI_API_KEY": "", "OPENROUTER_API_KEY": ""},
            clear=False,
        ):
            with (
                patch("app.services.ai_report.GROQ_API_KEY", ""),
                patch("app.services.ai_report.OPENROUTER_API_KEY", ""),
                patch("app.services.ai_report.reload_env"),
            ):
                missing = client.post(f"/workspace/projects/{project_id}/scans/{scan_id}/ai-summary")
        assert missing.status_code == 503

        def _make_stream_sequence():
            cm = MagicMock()
            cm.__enter__.return_value.stream.side_effect = [
                _fake_sse_stream(
                    [
                        _sse_data(
                            {
                                "choices": [
                                    {
                                        "delta": {
                                            "tool_calls": [
                                                {
                                                    "index": 0,
                                                    "id": "c1",
                                                    "function": {
                                                        "name": "save_finding_remediations",
                                                        "arguments": '{"items":[{"finding_id":"F1","steps":["Use prepared SQL placeholders."]}]}',
                                                    },
                                                }
                                            ]
                                        },
                                        "finish_reason": "tool_calls",
                                    }
                                ]
                            }
                        ),
                        "data: [DONE]",
                    ]
                ),
                _fake_sse_stream(
                    [
                        _sse_data({"choices": [{"delta": {"content": "# VERITAS Scan Executive Summary\n\n## Critical Issues\n\n"}}]}),
                        _sse_data({"choices": [{"delta": {"content": "- **P1**: Fix SQL injection in `api.py:20`."}, "finish_reason": "stop"}]}),
                        "data: [DONE]",
                    ]
                ),
            ]
            return cm

        # 1) Standard JSON mode -> generates & saves summary + countermeasures
        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "", "AI_API_KEY": "", "OPENROUTER_API_KEY": "sk-or-test-key"},
            clear=False,
        ):
            with (
                patch("app.services.ai_report.GROQ_API_KEY", ""),
                patch("app.services.ai_report.OPENROUTER_API_KEY", "sk-or-test-key"),
                patch("app.services.ai_report.reload_env"),
                patch("app.services.ai_report.httpx.Client", return_value=_make_stream_sequence()),
            ):
                ok = client.post(f"/workspace/projects/{project_id}/scans/{scan_id}/ai-summary")
        assert ok.status_code == 200
        body = ok.json()
        assert body["ai_status"] == "ok"
        assert "Fix SQL injection" in (body["ai_report"] or "")
        assert body["scan"]["summary"]["ai_report"] == body["ai_report"]

        findings_res = client.get(f"/workspace/scans/{scan_id}/findings")
        assert findings_res.status_code == 200
        cm = findings_res.json()["items"][0]["countermeasures"]
        assert cm and cm[0]["title"] == "AI recommended fix"

        # 2) Streaming SSE mode (?stream=1) -> emits SSE status, delta, and done frames with X-Accel-Buffering: no
        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "", "AI_API_KEY": "", "OPENROUTER_API_KEY": "sk-or-test-key"},
            clear=False,
        ):
            with (
                patch("app.services.ai_report.GROQ_API_KEY", ""),
                patch("app.services.ai_report.OPENROUTER_API_KEY", "sk-or-test-key"),
                patch("app.services.ai_report.reload_env"),
                patch("app.services.ai_report.httpx.Client", return_value=_make_stream_sequence()),
            ):
                sse_resp = client.post(f"/workspace/projects/{project_id}/scans/{scan_id}/ai-summary?stream=1")
        assert sse_resp.status_code == 200
        assert "text/event-stream" in (sse_resp.headers.get("content-type") or "")
        assert sse_resp.headers.get("x-accel-buffering") == "no"
        raw_sse = sse_resp.text
        assert "event: status" in raw_sse
        assert "event: delta" in raw_sse
        assert "event: done" in raw_sse
        assert "Fix SQL injection" in raw_sse


def test_new_engines_zizmor_actionlint_kube_linter_tflint(tmp_path):
    import json
    from unittest.mock import patch
    from app.schemas.workspace import ProjectCreate
    from app.services.engines import (
        ALL_ENGINES,
        run_actionlint,
        run_kube_linter,
        run_tflint,
        run_zizmor,
    )

    assert ProjectCreate(name="deep-default").security_level == "strict"
    for key in ("zizmor", "actionlint", "kube_linter", "tflint"):
        assert key in ALL_ENGINES

    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    wf = tmp_path / ".github" / "workflows" / "ci.yml"
    wf.write_text("name: CI\non: [push]\n", encoding="utf-8")

    (tmp_path / "k8s").mkdir()
    k8s = tmp_path / "k8s" / "deploy.yaml"
    k8s.write_text("apiVersion: apps/v1\nkind: Deployment\n", encoding="utf-8")

    (tmp_path / "infra").mkdir()
    tf = tmp_path / "infra" / "main.tf"
    tf.write_text('resource "null_resource" "x" {}\n', encoding="utf-8")

    class _Proc:
        def __init__(self, stdout: str, rc: int = 0):
            self.stdout = stdout
            self.stderr = ""
            self.returncode = rc

    zizmor_payload = json.dumps(
        [
            {
                "ident": "template-injection",
                "desc": "code injection via template expansion",
                "url": "https://docs.zizmor.sh/audits/#template-injection",
                "determinations": {"severity": "High", "confidence": "High", "persona": "Auditor"},
                "locations": [
                    {
                        "symbolic": {
                            "key": {"Local": {"verbatim_path": str(wf)}},
                            "annotation": "untrusted expansion",
                        },
                        "concrete": {"location": {"start_point": {"row": 7, "column": 4}, "end_point": {"row": 7, "column": 25}}},
                    }
                ],
                "ignored": False,
            }
        ]
    )
    actionlint_payload = json.dumps(
        [
            {
                "message": "github.event.head_commit.message is potentially untrusted",
                "filepath": ".github/workflows/ci.yml",
                "line": 8,
                "kind": "expression",
                "snippet": "run: echo ${{ github.event.head_commit.message }}",
            }
        ]
    )
    kube_payload = json.dumps(
        {
            "Reports": [
                {
                    "Check": "privileged-container",
                    "Diagnostic": {"Message": "container runs privileged"},
                    "Remediation": "Set securityContext.privileged to false.",
                    "Object": {"Metadata": {"FilePath": str(k8s)}},
                }
            ]
        }
    )
    tflint_payload = json.dumps(
        {
            "issues": [
                {
                    "rule": {"name": "terraform_required_version", "severity": "warning", "link": "https://tf.example"},
                    "message": "terraform required_version attribute is required",
                    "range": {"filename": "main.tf", "start": {"line": 1, "column": 1}, "end": {"line": 1, "column": 10}},
                }
            ]
        }
    )

    with (
        patch("app.services.engines.runners._which", return_value="/usr/local/bin/mock-tool"),
        patch("app.services.engines.runners.subprocess.run", return_value=_Proc(zizmor_payload, 1)),
    ):
        zf, zmeta = run_zizmor(tmp_path, security_level="strict")
    assert zmeta["findings"] == 1
    assert zf[0].severity == "high"
    assert zf[0].line_start == 8
    assert zf[0].file_path == ".github/workflows/ci.yml"

    with (
        patch("app.services.engines.runners._which", return_value="/usr/local/bin/actionlint"),
        patch("app.services.engines.runners.subprocess.run", return_value=_Proc(actionlint_payload, 1)),
    ):
        af, ameta = run_actionlint(tmp_path)
    assert ameta["findings"] == 1
    assert af[0].severity == "high"
    assert af[0].line_start == 8

    with (
        patch("app.services.engines.runners._which", return_value="/usr/local/bin/kube-linter"),
        patch("app.services.engines.runners.subprocess.run", return_value=_Proc(kube_payload, 1)),
    ):
        kf, kmeta = run_kube_linter(tmp_path)
    assert kmeta["findings"] == 1
    assert kf[0].severity == "high"
    assert kf[0].file_path == "k8s/deploy.yaml"

    with (
        patch("app.services.engines.runners._which", return_value="/usr/local/bin/tflint"),
        patch("app.services.engines.runners.subprocess.run", return_value=_Proc(tflint_payload, 2)),
    ):
        tf_findings, tf_meta = run_tflint(tmp_path)
    assert tf_meta["findings"] == 1
    assert tf_findings[0].severity == "medium"
    assert tf_findings[0].file_path == "infra/main.tf"
