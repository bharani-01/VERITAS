from __future__ import annotations

import json
import os
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

TEST_DB_DIR = tempfile.mkdtemp(prefix="veritas-phase6b-tests-")
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{Path(TEST_DB_DIR) / 'test_phase6b.db'}"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@example.com"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "StrongPass!123"
os.environ["EMAIL_DELIVERY_MODE"] = "Sink"
os.environ["TOKEN_ENCRYPTION_SECRET"] = "test-secret-for-phase6b-suite"

from app.core import database as db  # noqa: E402
from app.core.rate_limit import rate_limiter
from app.core.time import ensure_utc, utcnow  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuditEvent, EmailDelivery  # noqa: E402
from app.services.auth import bootstrap_admin_account, ensure_schema, hash_password  # noqa: E402
from app.services.compliance import compute_finding_sla  # noqa: E402
from app.services.store_identity import (  # noqa: E402
    UserView,
    append_user_identity,
    create_user,
    get_active_github_connection,
    get_user_by_id,
    mark_github_connection_flags,
    upsert_github_connection,
)
from app.services.store_projects import (  # noqa: E402
    append_project_config,
    append_project_repo_link,
    create_project,
    get_project,
    upsert_project_membership,
)
from app.services.store_scans import (  # noqa: E402
    create_finding_occurrence,
    create_sbom_version,
    create_scan,
    get_finding,
    upsert_suppression,
)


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
    rate_limiter.events.clear()
    db.reload_engine(f"sqlite:///{Path(TEST_DB_DIR) / 'test_phase6b.db'}")
    db.Base.metadata.drop_all(bind=db.engine)
    ensure_schema()
    with db.SessionLocal() as session:
        bootstrap_admin_account(session)
    with TestClient(app) as c:
        yield c


def _login(c: TestClient, email: str, password: str = "UserPass!123456"):
    rate_limiter.events.clear()
    resp = c.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text


# ============================================================================
# 1. Project Member RBAC Roles & Auditor Read-Only Enforcement
# ============================================================================


def test_project_member_rbac_roles_and_auditor_readonly(client: TestClient):
    owner_id = _make_active_user("rbac_owner@example.com")
    _make_active_user("rbac_auditor@example.com")
    _make_active_user("rbac_outsider@example.com")

    with db.SessionLocal() as session:
        proj = create_project(session, owner_user_id=owner_id, name="RBAC Enterprise Project")

        scan = create_scan(
            session,
            project_id=proj.id,
            created_by_user_id=owner_id,
            target="https://github.com/example/rbac-repo",
            status="succeeded",
        )

        finding = create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="semgrep",
            rule_id="python.sqli",
            vuln_family="sqli",
            cwe="CWE-89",
            owasp_category="A03:2021-Injection",
            severity="high",
            title="SQL Injection in query builder",
            file_path="app/db.py",
            line_start=42,
            risk_score=8.0,
            effective_priority_score=8.0,
            fingerprint="fp-rbac-sqli-1",
            commit=False,
        )
        create_sbom_version(
            session,
            scan_id=scan.id,
            project_id=proj.id,
            spec_version="CycloneDX-1.5",
            component_count=1,
            license_summary={"permissive": 1, "weak_copyleft": 0, "restricted_copyleft": 0, "unknown": 0},
            policy_violations_count=0,
            sbom_data={"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0", "licenses": [{"license": {"id": "MIT"}}]}]},
            commit=False,
        )
        session.commit()
        project_id = proj.id
        scan_id = scan.id
        finding_id = finding.id

    # Owner invites rbac_auditor@example.com with role='auditor'
    _login(client, "rbac_owner@example.com")
    add_resp = client.post(
        f"/workspace/projects/{project_id}/members",
        json={"email": "rbac_auditor@example.com", "role": "auditor"},
    )
    assert add_resp.status_code == 200, add_resp.text
    assert add_resp.json()["member"]["role"] == "auditor"

    members_resp = client.get(f"/workspace/projects/{project_id}/members")
    assert members_resp.status_code == 200
    assert members_resp.json()["total"] == 2
    client.post("/auth/logout")

    # Invited auditor can GET project scans, findings, SBOM, and compliance (200 OK)
    _login(client, "rbac_auditor@example.com")
    assert client.get(f"/workspace/projects/{project_id}").status_code == 200
    assert client.get(f"/workspace/projects/{project_id}/scans/{scan_id}/findings").status_code == 200
    assert client.get(f"/workspace/projects/{project_id}/scans/{scan_id}/sbom").status_code == 200
    assert client.get(f"/workspace/projects/{project_id}/scans/{scan_id}/compliance").status_code == 200

    # Invited auditor is blocked with 403 Forbidden on write mutations
    scan_trigger = client.post(
        f"/workspace/projects/{project_id}/scans",
        json={"target": "https://github.com/example/rbac-repo"},
    )
    assert scan_trigger.status_code == 403

    patch_attempt = client.patch(
        f"/workspace/findings/{finding_id}",
        json={"status": "false_positive", "suppress": True},
    )
    assert patch_attempt.status_code == 403
    client.post("/auth/logout")

    # Uninvited outsider still receives 404 Not Found
    _login(client, "rbac_outsider@example.com")
    assert client.get(f"/workspace/projects/{project_id}").status_code == 404
    assert client.get(f"/workspace/projects/{project_id}/scans/{scan_id}/compliance").status_code == 404


# ============================================================================
# 2. Two-Person Suppression Request & Security Lead Approval Workflow
# ============================================================================


def test_two_person_suppression_request_and_lead_approval(client: TestClient):
    owner_id = _make_active_user("gov_owner@example.com")
    _make_active_user("gov_dev@example.com")
    _make_active_user("gov_lead@example.com")

    with db.SessionLocal() as session:
        proj = create_project(
            session,
            owner_user_id=owner_id,
            name="Two-Person Governance App",
            require_suppression_approval=True,
        )

        scan = create_scan(
            session,
            project_id=proj.id,
            created_by_user_id=owner_id,
            target="https://github.com/example/gov-app",
            status="succeeded",
        )

        finding = create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="gitleaks",
            rule_id="generic-api-key",
            vuln_family="secret",
            cwe="CWE-798",
            severity="high",
            title="Test fixture token in mock_data.py",
            file_path="tests/mock_data.py",
            line_start=12,
            status="open",
            fingerprint="fp-gov-secret-12",
            commit=True,
        )
        project_id = proj.id
        finding_id = finding.id

    # Owner adds developer and security_lead
    _login(client, "gov_owner@example.com")
    assert (
        client.post(
            f"/workspace/projects/{project_id}/members",
            json={"email": "gov_dev@example.com", "role": "developer"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/workspace/projects/{project_id}/members",
            json={"email": "gov_lead@example.com", "role": "security_lead"},
        ).status_code
        == 200
    )
    client.post("/auth/logout")

    # Developer submits a risk-acceptance suppression request -> creates pending_approval, finding stays open
    _login(client, "gov_dev@example.com")
    patch_resp = client.patch(
        f"/workspace/findings/{finding_id}",
        json={
            "status": "false_positive",
            "suppress": True,
            "suppression_type": "risk_accepted",
            "justification": "Synthetic unit test fixture token, non-production.",
            "expires_in_days": 60,
        },
    )
    assert patch_resp.status_code == 200, patch_resp.text
    assert patch_resp.json()["finding"]["status"] == "open"

    supps_resp = client.get(f"/workspace/projects/{project_id}/suppressions")
    assert supps_resp.status_code == 200
    supps = supps_resp.json()["suppressions"]
    assert len(supps) == 1
    assert supps[0]["status"] == "pending_approval"
    assert supps[0]["suppression_type"] == "risk_accepted"
    suppression_id = supps[0]["id"]
    client.post("/auth/logout")

    # Security Lead approves the pending suppression -> finding transitions to false_positive + AuditEvent recorded
    _login(client, "gov_lead@example.com")
    review_resp = client.post(
        f"/workspace/projects/{project_id}/suppressions/{suppression_id}/review",
        json={
            "decision": "approved",
            "review_note": "Verified mock test key; approved for 60 days.",
            "expires_in_days": 60,
        },
    )
    assert review_resp.status_code == 200, review_resp.text
    assert review_resp.json()["suppression"]["status"] == "approved"

    with db.SessionLocal() as session:
        refreshed_finding = get_finding(session, finding_id)
        assert refreshed_finding is not None
        assert refreshed_finding.status == "false_positive"

        audit_row = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "finding.suppression.reviewed")
        )
        assert audit_row is not None


# ============================================================================
# 3. Expired Suppression Auto-Reopen & SLA Calculation
# ============================================================================


def test_expired_suppression_auto_reopens_and_sla_calculation(client: TestClient):
    owner_id = _make_active_user("sla_owner@example.com")

    with db.SessionLocal() as session:
        proj = create_project(
            session,
            owner_user_id=owner_id,
            name="SLA & Expiry App",
            sla_critical_days=5,
            sla_high_days=10,
        )

        due_crit, breached_crit = compute_finding_sla(proj, severity="critical", is_kev=True)
        expected_due = utcnow() + timedelta(days=5)
        assert abs((ensure_utc(due_crit) - expected_due).total_seconds()) < 10
        assert breached_crit is False

        scan = create_scan(
            session,
            project_id=proj.id,
            created_by_user_id=owner_id,
            target="https://github.com/example/sla-app",
            status="succeeded",
        )

        # Create a suppression whose expires_at is already in the past
        past_expiry = utcnow() - timedelta(days=2)
        upsert_suppression(
            session,
            project_id=proj.id,
            fingerprint="fp-expired-vuln-1",
            reason="Temporary 30d exception",
            created_by_user_id=owner_id,
            status="approved",
            suppression_type="risk_accepted",
            expires_at=past_expiry,
            commit=False,
        )
        create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="semgrep",
            rule_id="xss-rule",
            vuln_family="xss",
            cwe="CWE-79",
            severity="high",
            title="Reflected XSS in search param",
            file_path="src/views.py",
            line_start=20,
            status="false_positive",
            fingerprint="fp-expired-vuln-1",
            sla_due_at=utcnow() - timedelta(days=1),
            commit=False,
        )
        session.commit()
        project_id = proj.id
        scan_id = scan.id

    _login(client, "sla_owner@example.com")
    supps_resp = client.get(f"/workspace/projects/{project_id}/suppressions")
    assert supps_resp.status_code == 200
    supp_list = supps_resp.json()["suppressions"]
    assert len(supp_list) == 1
    assert supp_list[0]["status"] == "expired"

    # Verify the previously suppressed finding automatically reopened and flags sla_breached=True
    findings_resp = client.get(f"/workspace/projects/{project_id}/scans/{scan_id}/findings")
    assert findings_resp.status_code == 200
    f_item = findings_resp.json()["findings"][0]
    assert f_item["status"] == "open"
    assert f_item["sla_breached"] is True


# ============================================================================
# 4. Compliance Posture Mapping (OWASP / SOC 2 / ISO 27001) & Certificate Export
# ============================================================================


def test_compliance_posture_mapping_and_certificate_export(client: TestClient):
    owner_id = _make_active_user("comp_owner@example.com")

    with db.SessionLocal() as session:
        proj = create_project(session, owner_user_id=owner_id, name="Compliance Scorecard Service")

        scan = create_scan(
            session,
            project_id=proj.id,
            created_by_user_id=owner_id,
            target="https://github.com/example/compliance-service",
            commit_sha="a1b2c3d4e5f60718293a",
            status="succeeded",
        )

        # 1. SQL Injection -> OWASP A03:2021, SOC 2 CC7.1, ISO 27001 A.8.28
        create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="semgrep",
            rule_id="sqli",
            vuln_family="sqli",
            cwe="CWE-89",
            owasp_category="A03:2021-Injection",
            severity="critical",
            title="SQL Injection in raw query",
            file_path="app/repo.py",
            line_start=55,
            status="open",
            fingerprint="fp-comp-1",
            commit=False,
        )
        # 2. Hardcoded Secret -> OWASP A07:2021, SOC 2 CC6.1, ISO 27001 A.8.25
        create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="gitleaks",
            rule_id="aws-access-key",
            vuln_family="secret",
            cwe="CWE-798",
            severity="high",
            title="AWS Secret Key leaked",
            file_path="app/config.py",
            line_start=10,
            status="open",
            fingerprint="fp-comp-2",
            commit=False,
        )
        # 3. Restricted Copyleft License -> OWASP A06:2021, SOC 2 CC6.8, ISO 27001 A.5.36
        create_finding_occurrence(
            session,
            scan_id=scan.id,
            engine="trivy_license",
            rule_id="LICENSE-AGPL-3.0",
            vuln_family="license",
            cwe="CWE-1104",
            owasp_category="A06:2021-Vulnerable and Outdated Components",
            severity="high",
            title="Restricted Copyleft License Detected: pdf-lib@1.0.0 (AGPL-3.0)",
            file_path="package.json",
            line_start=1,
            status="open",
            fingerprint="fp-comp-3",
            commit=False,
        )
        create_sbom_version(
            session,
            scan_id=scan.id,
            project_id=proj.id,
            spec_version="CycloneDX-1.5",
            component_count=12,
            license_summary={"permissive": 11, "weak_copyleft": 0, "restricted_copyleft": 1, "unknown": 0},
            policy_violations_count=1,
            sbom_data={"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []},
            commit=False,
        )
        session.commit()
        project_id = proj.id
        scan_id = scan.id

    _login(client, "comp_owner@example.com")
    comp_resp = client.get(f"/workspace/projects/{project_id}/scans/{scan_id}/compliance")
    assert comp_resp.status_code == 200, comp_resp.text
    body = comp_resp.json()

    assert body["sbom_verified"] is True
    assert body["sbom_component_count"] == 12
    assert body["total_open_findings"] == 3

    owasp_controls = {c["control_id"]: c for c in body["frameworks"]["owasp_top_10"]["controls"]}
    assert owasp_controls["A03:2021"]["status"] == "fail"
    assert owasp_controls["A06:2021"]["status"] == "fail"
    assert owasp_controls["A07:2021"]["status"] == "fail"
    assert owasp_controls["A01:2021"]["status"] == "pass"

    soc2_controls = {c["control_id"]: c for c in body["frameworks"]["soc2"]["controls"]}
    assert soc2_controls["CC6.1"]["status"] == "fail"
    assert soc2_controls["CC6.8"]["status"] == "fail"
    assert soc2_controls["CC7.1"]["status"] == "fail"

    iso_controls = {c["control_id"]: c for c in body["frameworks"]["iso27001"]["controls"]}
    assert iso_controls["A.8.8"]["status"] == "fail"
    assert iso_controls["A.8.28"]["status"] == "fail"
    assert iso_controls["A.5.36"]["status"] == "fail"

    # Verify printable HTML Compliance Audit Certificate export
    cert_resp = client.get(f"/workspace/projects/{project_id}/scans/{scan_id}/compliance/export")
    assert cert_resp.status_code == 200
    assert "text/html" in cert_resp.headers.get("content-type", "")
    assert "VERITAS DevSecOps Compliance Audit Certificate" in cert_resp.text
    assert "Compliance Scorecard Service" in cert_resp.text
    assert "ISO/IEC 27001:2022 Annex A" in cert_resp.text


# ============================================================================
# 5. GitHub-Style User Search, Project Invites & Role Management
# ============================================================================


def test_workspace_user_search_and_invite_lifecycle(client: TestClient):
    owner_id = _make_active_user("team_owner@example.com")
    dev_id = _make_active_user("team_dev_alice@example.com")
    other_id = _make_active_user("team_other_bob@example.com")
    with db.SessionLocal() as session:
        append_user_identity(
            session,
            dev_id,
            username="alice_sec",
            display_name="Alice Researcher",
            commit=False,
        )
        append_user_identity(
            session,
            other_id,
            username="bob_decliner",
            display_name="Bob Decliner",
            commit=False,
        )
        # Create a pending (unapproved) user that search must NOT surface
        create_user(
            session,
            email="unapproved_carol@example.com",
            username="carol_pending",
            display_name="Carol Pending",
            password_hash=hash_password("UserPass!123456"),
            role="user",
            status="pending",
            commit=False,
        )
        proj = create_project(session, owner_user_id=owner_id, name="Invite Governance App")
        project_id = proj.id

    _login(client, "team_owner@example.com")

    # Search by @username strips leading '@' and masks email
    search_resp = client.get(f"/workspace/users/search?q=@alice_sec&project_id={project_id}")
    assert search_resp.status_code == 200, search_resp.text
    matches = search_resp.json()["items"]
    assert len(matches) == 1
    assert matches[0]["id"] == dev_id
    assert matches[0]["username"] == "alice_sec"
    assert matches[0]["display_name"] == "Alice Researcher"
    assert "***" in matches[0]["email_hint"]
    assert matches[0]["email_hint"] != "team_dev_alice@example.com"
    assert matches[0]["existing_role"] is None

    # Pending accounts must never appear in workspace user search
    pending_search = client.get("/workspace/users/search?q=carol_pending")
    assert pending_search.status_code == 200
    assert pending_search.json()["items"] == []

    # Send invitation requiring explicit acceptance
    inv_resp = client.post(
        f"/workspace/projects/{project_id}/members",
        json={"username": "alice_sec", "role": "developer", "require_acceptance": True},
    )
    assert inv_resp.status_code == 200, inv_resp.text
    inv_member = inv_resp.json()["member"]
    assert inv_member["invite_status"] == "pending"
    assert inv_member["role"] == "developer"

    # Also invite bob cleanly so we test decline workflow
    inv_bob = client.post(
        f"/workspace/projects/{project_id}/members",
        json={"user_id": other_id, "role": "auditor", "require_acceptance": True},
    )
    assert inv_bob.status_code == 200
    assert inv_bob.json()["member"]["invite_status"] == "pending"
    client.post("/auth/logout")

    # While pending, Alice sees invite endpoints + notification, NOT project workspace access
    _login(client, "team_dev_alice@example.com")
    assert client.get(f"/workspace/projects/{project_id}").status_code == 404

    invites_resp = client.get("/workspace/project-invites")
    assert invites_resp.status_code == 200, invites_resp.text
    assert invites_resp.json()["total"] == 1
    assert invites_resp.json()["items"][0]["project_id"] == project_id
    assert invites_resp.json()["items"][0]["role"] == "developer"

    detail_resp = client.get(f"/workspace/projects/{project_id}/invite")
    assert detail_resp.status_code == 200, detail_resp.text
    assert detail_resp.json()["invite"]["project_name"] == "Invite Governance App"
    assert detail_resp.json()["invite"]["invite_status"] == "pending"

    notifs_resp = client.get("/workspace/notifications?category=team_invite")
    assert notifs_resp.status_code == 200
    assert notifs_resp.json()["total"] >= 1
    assert notifs_resp.json()["items"][0]["action_url"] == f"/user/invites/{project_id}"

    # Alice accepts the invite
    accept_resp = client.post(
        f"/workspace/projects/{project_id}/members/respond",
        json={"decision": "accepted"},
    )
    assert accept_resp.status_code == 200, accept_resp.text
    assert accept_resp.json()["member"]["invite_status"] == "accepted"

    # Notifications reflect live accepted status instead of stale pending metadata
    notifs_after_accept = client.get("/workspace/notifications?category=team_invite")
    assert notifs_after_accept.status_code == 200
    assert notifs_after_accept.json()["items"][0]["metadata"]["invite_status"] == "accepted"

    # Now Alice has developer role access
    proj_get = client.get(f"/workspace/projects/{project_id}")
    assert proj_get.status_code == 200, proj_get.text
    assert proj_get.json()["project"]["my_role"] == "developer"

    # Developer cannot modify member roles (owner-only 403)
    bad_role_patch = client.patch(
        f"/workspace/projects/{project_id}/members/{dev_id}",
        json={"role": "security_lead"},
    )
    assert bad_role_patch.status_code == 403
    client.post("/auth/logout")

    # Bob declines invite
    _login(client, "team_other_bob@example.com")
    decline_resp = client.post(
        f"/workspace/projects/{project_id}/members/respond",
        json={"decision": "declined"},
    )
    assert decline_resp.status_code == 200
    assert decline_resp.json()["member"]["invite_status"] == "declined"
    assert client.get(f"/workspace/projects/{project_id}").status_code == 404
    client.post("/auth/logout")

    # Owner received acceptance/decline notifications and can upgrade Alice to security_lead
    _login(client, "team_owner@example.com")
    owner_notifs = client.get("/workspace/notifications")
    assert owner_notifs.status_code == 200
    titles = " ".join(n["title"] for n in owner_notifs.json()["items"])
    assert "accepted" in titles.lower()
    assert "declined" in titles.lower()

    role_patch = client.patch(
        f"/workspace/projects/{project_id}/members/{dev_id}",
        json={"role": "security_lead"},
    )
    assert role_patch.status_code == 200, role_patch.text
    assert role_patch.json()["member"]["role"] == "security_lead"

    # Re-sending declined invite to Bob transitions back to pending + sends another invite email
    resend_bob = client.patch(
        f"/workspace/projects/{project_id}/members/{other_id}",
        json={"role": "auditor", "resend_invite": True},
    )
    assert resend_bob.status_code == 200, resend_bob.text
    assert resend_bob.json()["member"]["invite_status"] == "pending"

    from app.services import email_templates

    with db.SessionLocal() as session:
        invite_emails = list(
            session.scalars(
                select(EmailDelivery).where(EmailDelivery.template == "project_invite")
            ).all()
        )
        assert {e.user_id for e in invite_emails} == {dev_id, other_id}
        assert len(invite_emails) == 3  # Alice initial + Bob initial + Bob resend

    rendered = email_templates.project_invite_email(
        display_name="Alice Researcher",
        inviter_name="@owner",
        project_name="Invite Governance App",
        role_label="Developer",
        requires_acceptance=True,
        action_url=f"https://veritas.trackifyapp.co.in/user/invites/{project_id}",
    )
    assert rendered.template == "project_invite"
    assert "Invite Governance App" in rendered.html
    assert f"/user/invites/{project_id}" in rendered.html


# ============================================================================
# 6. Admin Notification Studio, User Inbox & Notify-on-Scan Preferences
# ============================================================================


def test_admin_notifications_and_user_inbox_prefs(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.services.projects.enqueue_scan", lambda _scan_id: None)
    monkeypatch.setattr("app.services.scan_runner.enqueue_scan", lambda _scan_id: None)
    monkeypatch.setattr("app.services.projects.run_scan_job", lambda *_a, **_kw: None)
    alice_id = _make_active_user("notif_alice@example.com")
    bob_id = _make_active_user("notif_bob@example.com")

    # Non-admin users receive 403 Forbidden on admin notification dispatch
    _login(client, "notif_alice@example.com")
    assert (
        client.post(
            "/admin/notifications",
            json={"category": "update", "audience": "all", "title": "Nope", "body": "Forbidden"},
        ).status_code
        == 403
    )

    # Alice disables scan_started notifications, keeps promotions enabled
    pref_put = client.put(
        "/workspace/notification-preferences",
        json={"notify_on_scan_started": False, "receive_admin_promotions": True},
    )
    assert pref_put.status_code == 200
    assert pref_put.json()["preferences"]["notify_on_scan_started"] is False

    alice_proj = client.post("/workspace/projects", json={"name": "Alice Silent Scans"}).json()["project"]
    scan_res = client.post(
        f"/workspace/projects/{alice_proj['id']}/scans",
        json={"target": "example/silent", "scan_mode": "rules_only", "ref": "main"},
    )
    assert scan_res.status_code == 201, scan_res.text
    # Verify no scan-started notification was queued because notify_on_scan_started is False
    alice_scans_notif = client.get("/workspace/notifications?category=scan").json()
    assert alice_scans_notif["total"] == 0
    client.post("/auth/logout")

    # Bob opts OUT of admin promotions, keeps scan_started enabled
    _login(client, "notif_bob@example.com")
    client.put(
        "/workspace/notification-preferences",
        json={"receive_admin_promotions": False, "notify_on_scan_started": True},
    )
    bob_proj = client.post("/workspace/projects", json={"name": "Bob Noisy Scans"}).json()["project"]
    assert (
        client.post(
            f"/workspace/projects/{bob_proj['id']}/scans",
            json={"target": "example/noisy", "scan_mode": "rules_only", "ref": "main"},
        ).status_code
        == 201
    )
    bob_scans_notif = client.get("/workspace/notifications?category=scan").json()
    assert bob_scans_notif["total"] == 1
    assert "scan started" in bob_scans_notif["items"][0]["title"].lower()
    client.post("/auth/logout")

    # Admin dispatches a targeted alert to Alice and a broadcast promotion to All
    _login(client, "admin@example.com", "StrongPass!123")
    targeted = client.post(
        "/admin/notifications",
        json={
            "category": "alert",
            "priority": "high",
            "audience": "selected",
            "user_ids": [alice_id],
            "title": "Action Required: Policy Update",
            "body": "Please verify repository branch rules.",
            "action_url": "/user/projects",
            "action_label": "Open projects",
        },
    )
    assert targeted.status_code == 200, targeted.text
    assert targeted.json()["delivered_count"] == 1

    promo = client.post(
        "/admin/notifications",
        json={
            "category": "promotion",
            "priority": "normal",
            "audience": "all",
            "title": "VERITAS Pro Engines Now Available",
            "body": "Try multi-branch correlation across repositories.",
        },
    )
    assert promo.status_code == 200, promo.text
    # Delivered to admin + alice; bob opted out of promotions
    assert promo.json()["skipped_opt_out"] >= 1

    history = client.get("/admin/notifications/history").json()
    assert history["total"] >= 2
    client.post("/auth/logout")

    # Verify Bob did NOT receive the targeted alert or broadcast promotion
    _login(client, "notif_bob@example.com")
    bob_notifs = client.get("/workspace/notifications").json()
    bob_titles = [n["title"] for n in bob_notifs["items"]]
    assert "Action Required: Policy Update" not in bob_titles
    assert "VERITAS Pro Engines Now Available" not in bob_titles
    client.post("/auth/logout")

    # Verify Alice received both, can mark single read, mark all read, and archive/delete
    _login(client, "notif_alice@example.com")

    # Verify pagination (limit/offset/has_more) for scroll-based notification feed
    page_1 = client.get("/workspace/notifications?limit=1&offset=0").json()
    assert len(page_1["items"]) == 1
    assert page_1["filtered_total"] == 2
    assert page_1["has_more"] is True
    page_2 = client.get("/workspace/notifications?limit=1&offset=1").json()
    assert len(page_2["items"]) == 1
    assert page_2["has_more"] is False
    assert page_2["items"][0]["id"] != page_1["items"][0]["id"]

    alice_inbox = client.get("/workspace/notifications").json()
    assert alice_inbox["unread_count"] == 2
    first_id = alice_inbox["items"][0]["id"]

    read_one = client.patch(f"/workspace/notifications/{first_id}/read")
    assert read_one.status_code == 200
    assert read_one.json()["notification"]["read_at"] is not None
    assert client.get("/workspace/notifications").json()["unread_count"] == 1

    read_all = client.post("/workspace/notifications/read-all")
    assert read_all.status_code == 200
    assert client.get("/workspace/notifications").json()["unread_count"] == 0

    del_res = client.delete(f"/workspace/notifications/{first_id}")
    assert del_res.status_code == 200
    assert del_res.json()["archived"] is True
    assert client.get("/workspace/notifications").json()["total"] == 1


# ============================================================================
# 7. Multi-Branch Scanning, Branch Selector Metadata & Multi-Branch Push
# ============================================================================


def test_multi_branch_scans_and_branch_filter(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    from app.services import projects as project_svc

    monkeypatch.setattr("app.services.projects.enqueue_scan", lambda _scan_id: None)
    monkeypatch.setattr("app.services.scan_runner.enqueue_scan", lambda _scan_id: None)
    monkeypatch.setattr("app.services.projects.run_scan_job", lambda *_a, **_kw: None)
    branch_owner_id = _make_active_user("branch_owner@example.com")
    _login(client, "branch_owner@example.com")

    create_resp = client.post(
        "/workspace/projects",
        json={
            "name": "Multi-Branch Repo",
            "auto_scan_branch": "main",
            "monitored_branches": ["main", "develop"],
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    proj = create_resp.json()["project"]
    project_id = proj["id"]
    assert set(proj["monitored_branches"]) == {"main", "develop"}

    # Trigger multi-branch batch scan across 3 branches
    multi_resp = client.post(
        f"/workspace/projects/{project_id}/scans",
        json={
            "target": "example/multi-branch",
            "scan_mode": "rules_only",
            "refs": ["main", "develop", "release/v2"],
        },
    )
    assert multi_resp.status_code == 201, multi_resp.text
    scans = multi_resp.json()["scans"]
    assert len(scans) == 3
    assert {s["ref"] for s in scans} == {"main", "develop", "release/v2"}

    # Branch-filtered scan listing returns only matching ref
    dev_scans = client.get(f"/workspace/projects/{project_id}/scans?branch=develop").json()["items"]
    assert len(dev_scans) == 1
    assert dev_scans[0]["ref"] == "develop"

    # Project branches endpoint aggregates watched + scanned branches and counts
    branches_resp = client.get(f"/workspace/projects/{project_id}/branches")
    assert branches_resp.status_code == 200, branches_resp.text
    b_data = branches_resp.json()
    assert b_data["total_scans"] == 3
    branch_names = {b["name"]: b for b in b_data["branches"]}
    assert {"main", "develop", "release/v2"}.issubset(branch_names.keys())
    assert branch_names["develop"]["watched"] is True
    assert branch_names["release/v2"]["watched"] is False

    # Webhook push event on secondary watched branch ("develop") triggers auto-scan
    with db.SessionLocal() as session:
        proj_row = append_project_repo_link(
            session,
            project_id,
            actor_user_id=branch_owner_id,
            github_repo_id=999111,
            github_repo_full_name="example/multi-branch",
            auto_scan_on_push=True,
            commit=True,
        )
        assert proj_row is not None

        push_res = project_svc.handle_github_push_event(
            session,
            payload={
                "repository": {"id": 999111, "full_name": "example/multi-branch"},
                "ref": "refs/heads/develop",
                "after": "abcdef1234567890",
                "head_commit": {"id": "abcdef1234567890", "message": "Push to develop"},
                "pusher": {"name": "bharani-01"},
            },
            project=proj_row,
        )
        assert push_res["ok"] is True
        assert push_res.get("scan_id")

        # Unwatched branch push is skipped cleanly
        skip_res = project_svc.handle_github_push_event(
            session,
            payload={
                "repository": {"id": 999111, "full_name": "example/multi-branch"},
                "ref": "refs/heads/feature/unwatched",
                "after": "1111222233334444",
                "head_commit": {"id": "1111222233334444", "message": "Push unwatched"},
                "pusher": {"name": "bharani-01"},
            },
            project=proj_row,
        )
        assert skip_res.get("skipped") == "not_watched_branch"


def test_shared_project_collaborator_uses_owner_github_for_clone(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    import subprocess
    from app.core.crypto import encrypt_secret
    from app.services import github as github_svc
    from app.services import scan_clone

    owner_id = _make_active_user("gh_owner_main@example.com")
    collab_id = _make_active_user("gh_collab_dev@example.com")

    with db.SessionLocal() as session:
        upsert_github_connection(
            session,
            owner_id,
            github_user_id=88001,
            github_login="owner-org",
            token_encrypted=encrypt_secret("gho_owner_secret_token"),
            scopes="read:user repo",
            commit=False,
        )
        proj = create_project(
            session,
            owner_user_id=owner_id,
            name="Shared Linked Repo",
            github_repo_id=777001,
            github_repo_full_name="owner-org/shared-repo",
            github_default_branch="main",
            allow_developer_scans=True,
        )
        upsert_project_membership(
            session,
            project_id=proj.id,
            user_id=collab_id,
            actor_user_id=owner_id,
            role="developer",
            invite_status="accepted",
            commit=True,
        )
        proj_id = proj.id

    verified_for_users: list[str] = []

    def _fake_verify_owned_repo(db_sess, holder: UserView, repo_id: int):
        verified_for_users.append(holder.id)
        if holder.id != owner_id:
            from fastapi import HTTPException

            raise HTTPException(
                status_code=400,
                detail="Only repositories owned by your connected GitHub account can be linked.",
            )
        return {"id": repo_id, "full_name": "owner-org/shared-repo", "default_branch": "main"}

    monkeypatch.setattr(github_svc, "verify_owned_repo", _fake_verify_owned_repo)
    monkeypatch.setattr(scan_clone, "_git_bin", lambda: "git")

    def _fake_run(cmd, *args, **kwargs):
        if len(cmd) >= 2 and cmd[1] == "clone":
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "rev-parse" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="deadbeef1234567890\n", stderr="")
        if "log" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(scan_clone.subprocess, "run", _fake_run)

    with tempfile.TemporaryDirectory(prefix="veritas-shared-clone-") as tmp_dir, db.SessionLocal() as session:
        collab = get_user_by_id(session, collab_id)
        proj = get_project(session, proj_id)
        assert collab is not None and proj is not None
        cloned_path, meta = scan_clone.clone_project_repo(session, collab, proj, Path(tmp_dir), ref="main")
        assert cloned_path and Path(cloned_path).exists()
        assert meta.get("commit_sha") == "deadbeef1234567890"
        assert verified_for_users == [owner_id]

        # TOCTOU check: if owner disables developer scans before clone runs, block clone
        proj = append_project_config(
            session,
            proj.id,
            actor_user_id=owner_id,
            allow_developer_scans=False,
            commit=True,
        )
        with pytest.raises(scan_clone.CloneError, match="Developer scan permission is disabled"):
            scan_clone.clone_project_repo(session, collab, proj, Path(tmp_dir), ref="main")


# ============================================================================
# 8. Shared Scan Access Controls, Preflight Health & Anti-Misuse Safeguards
# ============================================================================


def test_collaborator_scan_access_controls_and_misuse_guards(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    from app.core.crypto import encrypt_secret
    from app.services import notifications as notif_svc
    from app.services import scan_clone

    monkeypatch.setattr("app.services.projects.enqueue_scan", lambda _scan_id: None)
    monkeypatch.setattr("app.services.projects.run_scan_job", lambda *_a, **_kw: None)

    owner_id = _make_active_user("sec_guard_owner@example.com")
    lead_id = _make_active_user("sec_guard_lead@example.com")
    dev_id = _make_active_user("sec_guard_dev@example.com")

    with db.SessionLocal() as session:
        upsert_github_connection(
            session,
            owner_id,
            github_user_id=91001,
            github_login="guard-owner",
            token_encrypted=encrypt_secret("gho_guard_owner_token"),
            scopes="read:user repo",
            needs_reauth=False,
            commit=False,
        )
        proj = create_project(
            session,
            owner_user_id=owner_id,
            name="Guardrail Repo",
            github_repo_id=91002,
            github_repo_full_name="guard-owner/guardrail-repo",
            github_default_branch="main",
            allow_developer_scans=False,
        )
        pid = proj.id
        upsert_project_membership(
            session, project_id=pid, user_id=lead_id, actor_user_id=owner_id, role="security_lead", invite_status="accepted", commit=False
        )
        upsert_project_membership(
            session, project_id=pid, user_id=dev_id, actor_user_id=owner_id, role="developer", invite_status="accepted", commit=False
        )
        session.commit()

    # 1. URL sanitization & ref injection validation
    assert notif_svc.sanitize_action_url("https://evil.example/phish") is None
    assert notif_svc.sanitize_action_url("//evil.example/phish") is None
    assert notif_svc.sanitize_action_url("/user/invites/123") == "/user/invites/123"
    with pytest.raises(scan_clone.CloneError, match="Invalid git branch"):
        scan_clone.validate_git_ref("--upload-pack=evil")

    # 2. 1-char user search prefix returns empty to block enumeration
    _login(client, "sec_guard_owner@example.com")
    assert client.get("/workspace/users/search?q=s").json()["items"] == []
    client.post("/auth/logout")

    # 3. Developer is blocked by default when allow_developer_scans=False
    _login(client, "sec_guard_dev@example.com")
    dev_proj = client.get(f"/workspace/projects/{pid}").json()["project"]
    assert dev_proj["allow_developer_scans"] is False
    assert dev_proj["can_trigger_scan"] is False
    assert "owners and security leads" in (dev_proj["scan_block_reason"] or "").lower()

    dev_scan_try = client.post(f"/workspace/projects/{pid}/scans", json={"scan_mode": "rules_only"})
    assert dev_scan_try.status_code == 403
    client.post("/auth/logout")

    # 4. Security lead cannot weaken owner governance settings, spoof target, or inject ref
    _login(client, "sec_guard_lead@example.com")
    weaken_gov = client.patch(
        f"/workspace/projects/{pid}",
        json={"allow_developer_scans": True, "require_suppression_approval": True},
    )
    assert weaken_gov.status_code == 403

    spoof_target = client.post(
        f"/workspace/projects/{pid}/scans",
        json={"target": "https://evil.example/other.git", "scan_mode": "rules_only"},
    )
    assert spoof_target.status_code == 400
    assert "match" in spoof_target.json()["detail"].lower()

    bad_ref = client.post(
        f"/workspace/projects/{pid}/scans",
        json={"ref": "--upload-pack=id", "scan_mode": "rules_only"},
    )
    assert bad_ref.status_code == 400

    # Security lead CAN trigger valid scan; second simultaneous scan on same branch returns 409 Conflict
    lead_scan = client.post(
        f"/workspace/projects/{pid}/scans",
        json={"ref": "main", "scan_mode": "rules_only"},
    )
    assert lead_scan.status_code == 201, lead_scan.text
    dup_scan = client.post(
        f"/workspace/projects/{pid}/scans",
        json={"ref": "main", "scan_mode": "rules_only"},
    )
    assert dup_scan.status_code == 409
    client.post("/auth/logout")

    # 5. Owner enables allow_developer_scans=True, then sets needs_reauth=True -> collaborator blocked at preflight (400)
    _login(client, "sec_guard_owner@example.com")
    enable_dev = client.patch(f"/workspace/projects/{pid}", json={"allow_developer_scans": True})
    assert enable_dev.status_code == 200
    assert enable_dev.json()["project"]["allow_developer_scans"] is True
    client.post("/auth/logout")

    _login(client, "sec_guard_dev@example.com")
    assert client.get(f"/workspace/projects/{pid}").json()["project"]["can_trigger_scan"] is True
    dev_allowed = client.post(
        f"/workspace/projects/{pid}/scans",
        json={"ref": "feature/ok", "scan_mode": "rules_only"},
    )
    assert dev_allowed.status_code == 201, dev_allowed.text

    with db.SessionLocal() as session:
        conn_row = get_active_github_connection(session, owner_id)
        assert conn_row is not None
        mark_github_connection_flags(session, owner_id, needs_reauth=True, commit=True)

    # Preflight stops scan synchronously when owner token needs reauth
    reauth_block = client.post(
        f"/workspace/projects/{pid}/scans",
        json={"ref": "release/v3", "scan_mode": "rules_only"},
    )
    assert reauth_block.status_code == 400
    assert "reconnect github" in reauth_block.json()["detail"].lower()



