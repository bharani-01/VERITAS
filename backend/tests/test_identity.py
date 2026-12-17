import os

os.environ["APP_ENV"] = "test"
os.environ["SESSION_COOKIE_SECURE"] = "false"
os.environ["VERITAS_BOOTSTRAP_ADMIN_EMAIL"] = "admin@veritas.example"
os.environ["VERITAS_BOOTSTRAP_ADMIN_PASSWORD"] = "bootstrap-password-123"
os.environ["VERITAS_BOOTSTRAP_ADMIN_NAME"] = "Bootstrap Admin"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool

from app import main
from app.core import database as db
from app.core.rate_limit import rate_limiter
from app.models import EmailDelivery, EmailDeliveryStatusEvent
from app.services.store_identity import get_user_by_email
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


def test_signup_verify_approve_login_and_deactivate():
    with fresh_client() as client:
        assert client.get("/auth/me").status_code == 401
        signup = client.post(
            "/auth/signup",
            json={"display_name": "Student One", "email": "Student@Example.com", "password": "a-secure-password-123"},
        )
        assert signup.status_code == 202
        with db.SessionLocal() as session:
            user = get_user_by_email(session, "student@example.com")
            assert user is not None
            assert user.status == "pending_verification"
            assert user.password_hash != "a-secure-password-123"
            verification = issue_token(session, user, "verification")
            session.commit()
        assert client.post("/auth/verify-email", json={"token": verification}).status_code == 200
        assert (
            client.post("/auth/login", json={"email": "student@example.com", "password": "a-secure-password-123"}).status_code
            == 403
        )
        admin = client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"})
        assert admin.status_code == 200
        with db.SessionLocal() as session:
            user = get_user_by_email(session, "student@example.com")
            user_id = user.id
        assert client.post(f"/admin/users/{user_id}/approve").status_code == 200
        dash = client.get("/admin/dashboard")
        assert dash.status_code == 200
        body = dash.json()
        assert body["totals"]["users"] >= 2
        assert "pending_approval" in body
        assert "recent_events" in body
        client.post("/auth/logout")
        assert (
            client.post("/auth/login", json={"email": "student@example.com", "password": "a-secure-password-123"}).status_code
            == 200
        )
        client.post("/auth/logout")
        client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"})
        assert client.post(f"/admin/users/{user_id}/deactivate").status_code == 200
        client.post("/auth/logout")
        assert (
            client.post("/auth/login", json={"email": "student@example.com", "password": "a-secure-password-123"}).status_code
            == 403
        )


def test_admin_audit_events_list_enrichment_and_auth_required():
    with fresh_client() as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["api"] == "up"
        assert client.get("/admin/audit-events").status_code == 401
        assert client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"}).status_code == 200
        feed = client.get("/admin/audit-events?page_size=20")
        assert feed.status_code == 200
        body = feed.json()
        assert "items" in body
        assert "total" in body
        assert "server_time" in body
        assert body["total"] >= 1
        assert any(item["action"] == "login_succeeded" for item in body["items"])
        login_ok = next(item for item in body["items"] if item["action"] == "login_succeeded")
        assert login_ok["status_code"] == 200
        assert login_ok["how"]["status_code"] == 200
        sample = body["items"][0]
        assert "ip_address" in sample
        assert "user_agent" in sample
        assert "actor" in sample
        assert "who" in sample and "what" in sample and "where" in sample and "how" in sample
        assert "summary" in sample
        assert "status_code" in sample
        assert client.post("/auth/login", json={"email": "admin@veritas.example", "password": "wrong-password"}).status_code == 401
        for _ in range(12):
            client.post("/auth/login", json={"email": "admin@veritas.example", "password": "wrong-password"})
        limited = client.post("/auth/login", json={"email": "admin@veritas.example", "password": "wrong-password"})
        assert limited.status_code == 429
        failures = client.get("/admin/audit-events?category=auth_failures")
        assert failures.status_code == 200
        fail_actions = {item["action"] for item in failures.json()["items"]}
        assert "login_failed" in fail_actions
        assert "rate_limited" in fail_actions
        assert any(item["status_code"] == 429 for item in failures.json()["items"])
        workspace = client.get("/admin/audit-events?category=workspace")
        assert workspace.status_code == 200
        admin_actions = client.get("/admin/audit-events?category=admin")
        assert admin_actions.status_code == 200

    with fresh_client() as client:
        client.post("/auth/login", json={"email": "admin@veritas.example", "password": "bootstrap-password-123"})
        with db.SessionLocal() as session:
            admin = get_user_by_email(session, "admin@veritas.example")
            reset = issue_token(session, admin, "password_reset")
            session.commit()
        assert (
            client.post("/auth/password-reset/confirm", json={"token": reset, "password": "replacement-password-123"}).status_code
            == 200
        )
        assert client.get("/auth/me").status_code == 401


def test_runtime_action_log_records_events(tmp_path, monkeypatch):
    from pathlib import Path
    from app.core.logging import configure_logging

    log_dir = tmp_path / "logs"
    monkeypatch.setenv("VERITAS_LOG_DIR", str(log_dir))
    configured = configure_logging(force=True)
    assert configured == Path(log_dir)

    with fresh_client() as client:
        assert client.get("/health").status_code == 200
        login_res = client.post(
            "/auth/login",
            json={"email": "admin@veritas.example", "password": "bootstrap-password-123"},
        )
        assert login_res.status_code == 200

    # Reset back to default test log dir so later tests don't keep pointing into tmp_path.
    monkeypatch.delenv("VERITAS_LOG_DIR", raising=False)
    configure_logging(force=True)

    actions_log = (log_dir / "veritas-actions.log").read_text(encoding="utf-8")
    assert "action=app_startup" in actions_log
    assert "path=/health" in actions_log
    assert "action=login_succeeded" in actions_log
    assert "bootstrap-password-123" not in actions_log
    assert (log_dir / "veritas.log").exists()


def test_email_delivery_suppressed_in_test_env(monkeypatch):
    from unittest.mock import patch
    from app.services import email as email_service

    monkeypatch.setattr(email_service, "RESEND_API_KEY", "re_dummy_key_not_live")
    with fresh_client():
        with db.SessionLocal() as session:
            with patch("app.services.email.httpx.Client") as client_cls:
                email_service.send_ops_scan_alert(
                    session,
                    project_name="Hook",
                    project_id="proj-1",
                    scan_id="scan-1",
                    status="completed",
                    owner_email="student@example.com",
                    issues=["gitleaks: missing module — gitleaks binary not found"],
                )
                session.commit()
                assert not client_cls.called

        with db.SessionLocal() as session:
            row = session.scalar(select(EmailDelivery).where(EmailDelivery.template == "ops_scan_alert"))
            assert row is not None
            ev = session.scalar(
                select(EmailDeliveryStatusEvent)
                .where(EmailDeliveryStatusEvent.delivery_id == row.id)
                .order_by(EmailDeliveryStatusEvent.version_seq.desc())
            )
            assert ev is not None
            assert ev.delivery_status == "queued"
