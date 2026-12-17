from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import StaticPool

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("SESSION_COOKIE_SECURE", "false")

from app import main
from app.core import database as db
from app.core.rate_limit import rate_limiter
from app.core.time import utcnow
from app.db.ledger_ddl import (
    IMMUTABLE_TABLES,
    MUTABLE_CACHE_TABLES,
    apply_v2_ledger_ddl,
    drop_v2_ledger_objects,
)
from app.models import (
    AuditEvent,
    BlockedIpEvent,
    EntityStateHistory,
    RawPayloadBlob,
    VulnRuleCatalog,
)
from app.models.identity_v2 import UserNotificationRule
from app.models.workspace_v2 import (
    FindingEngineDetection,
    ProjectMonitoredBranch,
    ProjectScanEngine,
    ScanPathExcludeSnapshot,
)
from app.services.auth import bootstrap_admin_account, ensure_schema, hash_password
from app.services.state_history import verify_state_history_chain
from app.services.store_identity import create_user, update_user_notification_rules
from app.services.store_projects import create_project
from app.services.store_scans import (
    append_finding_workflow,
    create_finding_occurrence,
    create_scan,
    upsert_scan_progress,
)


def _fresh_sqlite_client() -> TestClient:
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


def test_immutable_triggers_block_update_and_delete_while_caches_remain_mutable():
    with _fresh_sqlite_client() as client:
        assert client.get("/health").status_code == 200
        with db.SessionLocal() as session:
            u = create_user(
                session,
                email="immut@example.com",
                password_hash=hash_password("ValidPass!1234"),
                display_name="Immutable User",
                role="user",
                status="active",
                email_verified_at=utcnow(),
                approved_at=utcnow(),
            )
            proj = create_project(
                session,
                owner_user_id=u.id,
                name="Ledger Repo",
                monitored_branches=["main", "develop"],
            )
            scan = create_scan(
                session,
                project_id=proj.id,
                created_by_user_id=u.id,
                target="example/repo",
                engines=["semgrep", "gitleaks"],
                path_excludes=["dist/**"],
                status="running",
            )
            finding = create_finding_occurrence(
                session,
                scan_id=scan.id,
                engine="semgrep",
                rule_id="python.sqli",
                vuln_family="sqli",
                severity="high",
                title="SQL Injection",
                file_path="app.py",
                line_start=12,
                matched_engines=["semgrep", "bandit"],
                raw_payload={"sample": "same-payload"},
                commit=True,
            )

            update_user_notification_rules(
                session,
                u.id,
                {"notify_on_scan_started": True, "notify_on_critical_findings": False},
            )
            # Assert 1NF normalized child tables populated (no JSON blobs needed for settings)
            assert session.scalar(
                select(func.count()).select_from(UserNotificationRule).where(UserNotificationRule.user_id == u.id)
            ) >= 2
            assert set(
                session.scalars(
                    select(ProjectMonitoredBranch.branch_name).where(ProjectMonitoredBranch.project_id == proj.id)
                ).all()
            ) == {"main", "develop"}
            assert set(
                session.scalars(
                    select(ProjectScanEngine.engine_name).where(ProjectScanEngine.project_id == proj.id)
                ).all()
            ) >= {"semgrep"}
            assert set(
                session.scalars(
                    select(ScanPathExcludeSnapshot.glob_pattern).where(ScanPathExcludeSnapshot.scan_id == scan.id)
                ).all()
            ) == {"dist/**"}
            assert set(
                session.scalars(
                    select(FindingEngineDetection.engine_name).where(FindingEngineDetection.finding_id == finding.id)
                ).all()
            ) == {"semgrep", "bandit"}
            assert session.scalar(select(func.count()).select_from(VulnRuleCatalog)) >= 1

            # Identical raw payloads share one content-addressable blob row
            blobs_before = session.scalar(select(func.count()).select_from(RawPayloadBlob))
            create_finding_occurrence(
                session,
                scan_id=scan.id,
                engine="semgrep",
                rule_id="python.sqli",
                vuln_family="sqli",
                severity="high",
                title="SQL Injection 2",
                file_path="app2.py",
                line_start=20,
                raw_payload={"sample": "same-payload"},
                commit=True,
            )
            blobs_after = session.scalar(select(func.count()).select_from(RawPayloadBlob))
            assert blobs_after == blobs_before

            # Operational cache table `scan_live_progress` IS mutable (UPSERT / DELETE allowed)
            upsert_scan_progress(session, scan.id, {"phase": "scanning", "percent": 50, "log": "Running"})
            upsert_scan_progress(session, scan.id, {"phase": "completed", "percent": 100, "log": "Done"})
            session.execute(text("DELETE FROM scan_live_progress WHERE scan_id = :sid"), {"sid": scan.id})
            session.add(
                BlockedIpEvent(
                    ip_address="203.0.113.5",
                    version_seq=1,
                    action="quarantined",
                    reason="trigger_test",
                    attack_category="sqli",
                    hit_count=5,
                )
            )
            session.add(
                AuditEvent(
                    actor_user_id=u.id,
                    action="ledger_trigger_test",
                )
            )
            session.commit()

        # Verify UPDATE and DELETE trigger aborts on every major immutable table
        with db.SessionLocal() as session:
            blocked_statements = [
                ("UPDATE users_hub SET created_at = created_at", "DELETE FROM users_hub"),
                ("UPDATE user_identity_versions SET display_name = 'hacked'", "DELETE FROM user_identity_versions"),
                ("UPDATE user_governance_history SET role = 'admin'", "DELETE FROM user_governance_history"),
                ("UPDATE projects_hub SET created_at = created_at", "DELETE FROM projects_hub"),
                ("UPDATE project_config_versions SET name = 'tampered'", "DELETE FROM project_config_versions"),
                ("UPDATE scans_hub SET target = 'tampered'", "DELETE FROM scans_hub"),
                ("UPDATE scan_state_history SET status = 'failed'", "DELETE FROM scan_state_history"),
                ("UPDATE finding_occurrences SET title = 'tampered'", "DELETE FROM finding_occurrences"),
                ("UPDATE finding_workflow_history SET status = 'fixed'", "DELETE FROM finding_workflow_history"),
                ("UPDATE blocked_ip_events SET reason = 'tampered'", "DELETE FROM blocked_ip_events"),
                ("UPDATE entity_state_history SET reason = 'tampered'", "DELETE FROM entity_state_history"),
                ("UPDATE audit_events SET action = 'tampered'", "DELETE FROM audit_events"),
            ]
            for upd_sql, del_sql in blocked_statements:
                with pytest.raises(DBAPIError, match="immutable ledger"):
                    session.execute(text(upd_sql))
                session.rollback()
                with pytest.raises(DBAPIError, match="immutable ledger"):
                    session.execute(text(del_sql))
                session.rollback()


def test_tombstone_soft_deletes_and_admin_state_history_api_and_csv():
    with _fresh_sqlite_client() as client:
        assert client.get("/health").status_code == 200

        with db.SessionLocal() as session:
            create_user(
                session,
                email="ledger_admin@example.com",
                password_hash=hash_password("AdminPass!1234"),
                role="admin",
                status="active",
                email_verified_at=utcnow(),
                approved_at=utcnow(),
            )
            user = create_user(
                session,
                email="dev_ledger@example.com",
                password_hash=hash_password("ValidPass!1234"),
                role="user",
                status="active",
                email_verified_at=utcnow(),
                approved_at=utcnow(),
            )
            user_id = user.id

        # Non-admin user cannot read admin state history endpoints
        assert (
            client.post("/auth/login", json={"email": "dev_ledger@example.com", "password": "ValidPass!1234"}).status_code
            == 200
        )
        assert client.get("/admin/state-history").status_code == 403
        assert client.get("/admin/state-history/export.csv").status_code == 403
        assert client.get("/admin/state-history/verify-chain").status_code == 403

        proj_res = client.post("/workspace/projects", json={"name": "Soft Delete Ledger App"})
        assert proj_res.status_code == 201
        project_id = proj_res.json()["project"]["id"]

        scan_res = client.post(
            f"/workspace/projects/{project_id}/scans",
            json={"target": "example/soft-del", "scan_mode": "rules_only"},
        )
        assert scan_res.status_code == 201
        scan_id = scan_res.json()["scan"]["id"]

        with db.SessionLocal() as session:
            finding = create_finding_occurrence(
                session,
                scan_id=scan_id,
                engine="semgrep",
                rule_id="xss",
                vuln_family="xss",
                severity="medium",
                title="Reflected XSS",
                file_path="ui.tsx",
                line_start=5,
                commit=True,
            )
            append_finding_workflow(
                session,
                finding.id,
                status="triage",
                reason="triaged_by_dev",
                actor_user_id=user_id,
                commit=True,
            )

        # Tombstone soft-delete project: disappears from API & views, kept in immutable history
        del_res = client.delete(f"/workspace/projects/{project_id}")
        assert del_res.status_code == 204
        assert client.get(f"/workspace/projects/{project_id}").status_code == 404
        assert all(p["id"] != project_id for p in client.get("/workspace/projects").json()["items"])

        with db.SessionLocal() as session:
            cur_row = session.execute(
                text("SELECT * FROM v_projects_current WHERE id = :pid"),
                {"pid": project_id},
            ).mappings().first()
            assert cur_row is None  # Filtered out by `WHERE is_tombstone = false`
            hub_exists = session.execute(
                text("SELECT id FROM projects_hub WHERE id = :pid"),
                {"pid": project_id},
            ).scalar()
            assert hub_exists == project_id

        # Admin queries, verifies hash chain, and downloads CSV export
        client.post("/auth/logout")
        assert (
            client.post("/auth/login", json={"email": "ledger_admin@example.com", "password": "AdminPass!1234"}).status_code
            == 200
        )

        hist_res = client.get(f"/admin/state-history?entity_id={project_id}")
        assert hist_res.status_code == 200, hist_res.text
        hist_items = hist_res.json()["items"]
        assert len(hist_items) >= 2
        statuses = [item["next_status"] for item in hist_items]
        assert "deleted" in statuses

        verify_res = client.get("/admin/state-history/verify-chain")
        assert verify_res.status_code == 200, verify_res.text
        vdata = verify_res.json()
        assert vdata["valid"] is True
        assert vdata["checked_records"] >= 4
        assert len(vdata["head_hash"]) == 64

        csv_res = client.get("/admin/state-history/export.csv")
        assert csv_res.status_code == 200
        assert "text/csv" in csv_res.headers.get("content-type", "")
        assert "entity_type" in csv_res.text
        assert project_id in csv_res.text

        # Sanity check IMMUTABLE_TABLES and MUTABLE_CACHE_TABLES are disjoint
        assert not (set(IMMUTABLE_TABLES) & set(MUTABLE_CACHE_TABLES))


def test_postgres_v2_ledger_triggers_and_chain_parity():
    pg_url = os.environ.get("VERITAS_TEST_PG_URL")
    if not pg_url:
        pytest.skip("Set VERITAS_TEST_PG_URL to run PostgreSQL 18 ledger parity tests")

    orig_url = db.DATABASE_URL
    try:
        db.reload_engine(pg_url)
        drop_v2_ledger_objects(db.engine)
        db.Base.metadata.drop_all(bind=db.engine)
        db.Base.metadata.create_all(bind=db.engine)
        apply_v2_ledger_ddl(db.engine)

        with db.SessionLocal() as session:
            bootstrap_admin_account(session)
            u = create_user(
                session,
                email="pg_parity@example.com",
                password_hash=hash_password("ValidPass!1234"),
                role="user",
                status="active",
                email_verified_at=utcnow(),
                approved_at=utcnow(),
            )
            proj = create_project(
                session,
                owner_user_id=u.id,
                name="PG18 Ledger Project",
                monitored_branches=["main", "staging"],
            )
            scan = create_scan(
                session,
                project_id=proj.id,
                created_by_user_id=u.id,
                target="org/pg-repo",
                status="queued",
            )
            finding = create_finding_occurrence(
                session,
                scan_id=scan.id,
                engine="trivy",
                rule_id="CVE-2026-0001",
                vuln_family="sca",
                severity="critical",
                title="Critical CVE on PG",
                file_path="package.json",
                line_start=1,
                commit=True,
            )
            append_finding_workflow(
                session,
                finding.id,
                status="triage",
                reason="pg_triage_test",
                actor_user_id=u.id,
                commit=True,
            )

            # Verify PG chain integrity & advisory lock
            chain_res = verify_state_history_chain(session)
            assert chain_res["valid"] is True
            assert chain_res["checked_records"] >= 4

            # Verify PG BEFORE UPDATE OR DELETE trigger blocks mutations
            with pytest.raises(DBAPIError, match="immutable ledger violation"):
                session.execute(text("UPDATE users_hub SET created_at = NOW()"))
            session.rollback()
            with pytest.raises(DBAPIError, match="immutable ledger violation"):
                session.execute(text("DELETE FROM entity_state_history"))
            session.rollback()

            # Verify operational cache table can update/delete on PG
            upsert_scan_progress(session, scan.id, {"phase": "scanning", "percent": 77, "log": "PG progress"})
            upsert_scan_progress(session, scan.id, {"phase": "completed", "percent": 100, "log": "PG done"})
            session.execute(text("DELETE FROM scan_live_progress WHERE scan_id = :sid"), {"sid": scan.id})
            session.commit()
    finally:
        db.reload_engine(orig_url)
