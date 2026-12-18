"""PostgreSQL 18 & SQLite DDL: immutability triggers, current-state views, BRIN indexes & role grants."""

from __future__ import annotations

import logging
import re

from sqlalchemy import event
from sqlalchemy.engine import Connection, Engine

from app.models.base import Base

logger = logging.getLogger(__name__)

_SAFE_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")

MUTABLE_CACHE_TABLES: tuple[str, ...] = (
    "auth_sessions",
    "one_time_tokens",
    "scan_live_progress",
    "http_request_events",
)

IMMUTABLE_TABLES: tuple[str, ...] = (
    "users_hub",
    "user_identity_versions",
    "user_credential_versions",
    "user_governance_history",
    "user_notification_rules",
    "user_login_events",
    "github_connection_versions",
    "audit_events",
    "email_deliveries",
    "email_delivery_status_events",
    "blocked_ip_events",
    "system_setting_versions",
    "projects_hub",
    "project_config_versions",
    "project_scan_engines",
    "project_path_excludes",
    "project_repo_link_versions",
    "project_monitored_branches",
    "project_memberships",
    "project_membership_history",
    "raw_payload_blobs",
    "vuln_rules_catalog",
    "cve_intel_versions",
    "scans_hub",
    "scan_engine_selections",
    "scan_path_exclude_snapshots",
    "scan_commit_contexts",
    "scan_share_versions",
    "scan_state_history",
    "scan_severity_counts",
    "finding_occurrences",
    "finding_engine_detections",
    "finding_workflow_history",
    "finding_ai_triages",
    "finding_countermeasures",
    "finding_remediation_prs",
    "suppression_decisions",
    "scan_sbom_versions",
    "scan_sbom_license_counts",
    "notifications_hub",
    "notification_status_history",
    "project_autofix_policies",
    "autofix_jobs",
    "autofix_job_events",
    "entity_state_history",
)

V2_VIEWS: tuple[str, ...] = (
    "v_autofix_jobs_current",
    "v_project_autofix_policies_current",
    "v_admin_state_timeline",
    "v_notifications_current",
    "v_cve_intel_current",
    "v_github_connections_current",
    "v_system_settings_current",
    "v_blocked_ips_current",
    "v_suppressions_current",
    "v_findings_current",
    "v_scans_current",
    "v_project_members_current",
    "v_projects_current",
    "v_users_current",
)


def _assert_ident(name: str) -> str:
    if not _SAFE_IDENT_RE.fullmatch(name):
        raise ValueError(f"Unsafe SQL identifier: {name!r}")
    return name


def _sqlite_views_sql() -> list[str]:
    return [
        """
        CREATE VIEW IF NOT EXISTS v_users_current AS
        WITH idv AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY version_seq DESC) AS rn
            FROM user_identity_versions
        ),
        cred AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY version_seq DESC) AS rn
            FROM user_credential_versions
        ),
        gov AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY version_seq DESC) AS rn
            FROM user_governance_history
        ),
        login AS (
            SELECT user_id, MAX(recorded_at) AS last_login_at
            FROM user_login_events
            GROUP BY user_id
        )
        SELECT
            u.id,
            idv.display_name,
            idv.username,
            idv.avatar,
            idv.email,
            cred.password_hash,
            cred.force_password_reset,
            gov.role,
            gov.status,
            gov.email_verified_at,
            gov.approved_at,
            gov.approved_by_user_id,
            gov.deactivated_at,
            login.last_login_at,
            u.created_at,
            gov.recorded_at AS updated_at
        FROM users_hub u
        JOIN idv ON idv.user_id = u.id AND idv.rn = 1 AND idv.is_tombstone = 0
        JOIN cred ON cred.user_id = u.id AND cred.rn = 1
        JOIN gov ON gov.user_id = u.id AND gov.rn = 1
        LEFT JOIN login ON login.user_id = u.id
        """,
        """
        CREATE VIEW IF NOT EXISTS v_projects_current AS
        WITH cfg AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY project_id ORDER BY version_seq DESC) AS rn
            FROM project_config_versions
        ),
        repo AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY project_id ORDER BY version_seq DESC) AS rn
            FROM project_repo_link_versions
        )
        SELECT
            p.id,
            p.owner_user_id,
            cfg.version_seq AS config_version_seq,
            cfg.name,
            cfg.description,
            cfg.security_level,
            cfg.criticality,
            cfg.base_url,
            cfg.notify_email_default,
            cfg.notify_in_app_default,
            cfg.sla_critical_days,
            cfg.sla_high_days,
            cfg.sla_medium_days,
            cfg.sla_low_days,
            cfg.require_suppression_approval,
            cfg.allow_developer_scans,
            cfg.scan_mode,
            cfg.scan_scope,
            cfg.fail_severity,
            CASE WHEN repo.is_unlinked = 1 THEN NULL ELSE repo.github_repo_id END AS github_repo_id,
            CASE WHEN repo.is_unlinked = 1 THEN NULL ELSE repo.github_repo_full_name END AS github_repo_full_name,
            CASE WHEN repo.is_unlinked = 1 THEN NULL ELSE repo.github_default_branch END AS github_default_branch,
            CASE WHEN repo.is_unlinked = 1 THEN NULL ELSE repo.github_html_url END AS github_html_url,
            CASE WHEN repo.is_unlinked = 1 THEN 0 ELSE repo.auto_scan_on_push END AS auto_scan_on_push,
            CASE WHEN repo.is_unlinked = 1 THEN NULL ELSE repo.auto_scan_branch END AS auto_scan_branch,
            CASE WHEN repo.is_unlinked = 1 THEN NULL ELSE repo.github_webhook_id END AS github_webhook_id,
            CASE WHEN repo.is_unlinked = 1 THEN NULL ELSE repo.github_webhook_secret END AS github_webhook_secret,
            repo.version_seq AS repo_link_version_seq,
            p.created_at,
            cfg.recorded_at AS updated_at
        FROM projects_hub p
        JOIN cfg ON cfg.project_id = p.id AND cfg.rn = 1 AND cfg.is_tombstone = 0
        LEFT JOIN repo ON repo.project_id = p.id AND repo.rn = 1
        """,
        """
        CREATE VIEW IF NOT EXISTS v_project_members_current AS
        WITH hist AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY membership_id ORDER BY version_seq DESC) AS rn
            FROM project_membership_history
        )
        SELECT
            m.id,
            m.project_id,
            m.user_id,
            hist.role,
            hist.invite_status,
            hist.actor_user_id AS added_by_user_id,
            hist.invited_at,
            hist.responded_at,
            m.created_at
        FROM project_memberships m
        JOIN hist ON hist.membership_id = m.id AND hist.rn = 1 AND hist.is_removed = 0
        """,
        """
        CREATE VIEW IF NOT EXISTS v_scans_current AS
        WITH st AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY scan_id ORDER BY version_seq DESC) AS rn
            FROM scan_state_history
        ),
        sh AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY scan_id ORDER BY version_seq DESC) AS rn
            FROM scan_share_versions
        ),
        cm AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY scan_id ORDER BY version_seq DESC) AS rn
            FROM scan_commit_contexts
        )
        SELECT
            s.id,
            s.project_id,
            s.created_by_user_id,
            s.source,
            s.target,
            s.security_level,
            s.scan_mode,
            s.scan_scope,
            s.ref,
            s.fail_severity,
            s.notify_email,
            s.notify_in_app,
            COALESCE(st.eta_seconds, s.eta_seconds) AS eta_seconds,
            st.status,
            st.error_message,
            st.cancel_requested,
            st.raw_findings_count,
            st.correlated_findings_count,
            st.kev_findings_count,
            st.findings_count,
            st.max_risk,
            st.started_at,
            st.finished_at,
            cm.commit_sha,
            cm.commit_short,
            cm.commit_message,
            cm.commit_author,
            CASE WHEN sh.is_revoked = 1 THEN NULL ELSE sh.share_token END AS share_token,
            s.created_at
        FROM scans_hub s
        JOIN st ON st.scan_id = s.id AND st.rn = 1
        LEFT JOIN sh ON sh.scan_id = s.id AND sh.rn = 1
        LEFT JOIN cm ON cm.scan_id = s.id AND cm.rn = 1
        """,
        """
        CREATE VIEW IF NOT EXISTS v_findings_current AS
        WITH wf AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY version_seq DESC) AS rn
            FROM finding_workflow_history
        ),
        ai AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY version_seq DESC) AS rn
            FROM finding_ai_triages
        ),
        pr AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY version_seq DESC) AS rn
            FROM finding_remediation_prs
        )
        SELECT
            f.id,
            f.scan_id,
            rc.engine,
            rc.rule_id,
            rc.vuln_family,
            rc.cwe,
            rc.owasp_category,
            f.cve_id,
            f.fingerprint,
            f.title,
            f.message,
            f.severity,
            f.file_path,
            f.line_start,
            f.line_end,
            f.snippet,
            f.risk_score,
            f.confidence_level,
            f.engine_count,
            f.is_kev,
            f.kev_due_date,
            f.epss_score,
            f.epss_percentile,
            f.effective_priority_score,
            f.sla_due_at,
            f.raw_payload_sha256,
            COALESCE(wf.status, 'open') AS status,
            ai.ai_verdict,
            ai.ai_rationale,
            pr.pr_url AS remediation_pr_url,
            pr.pr_number AS remediation_pr_number,
            pr.branch_name AS remediation_branch,
            pr.pr_state AS remediation_pr_state,
            pr.recorded_at AS remediation_created_at,
            f.created_at
        FROM finding_occurrences f
        JOIN vuln_rules_catalog rc ON rc.id = f.rule_catalog_id
        LEFT JOIN wf ON wf.finding_id = f.id AND wf.rn = 1
        LEFT JOIN ai ON ai.finding_id = f.id AND ai.rn = 1
        LEFT JOIN pr ON pr.finding_id = f.id AND pr.rn = 1
        WHERE COALESCE(wf.status, 'open') != 'superseded'
        """,
        """
        CREATE VIEW IF NOT EXISTS v_suppressions_current AS
        WITH ranked AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY suppression_id ORDER BY version_seq DESC) AS rn
            FROM suppression_decisions
        )
        SELECT * FROM ranked WHERE rn = 1 AND is_tombstone = 0
        """,
        """
        CREATE VIEW IF NOT EXISTS v_blocked_ips_current AS
        WITH ranked AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY ip_address ORDER BY version_seq DESC) AS rn
            FROM blocked_ip_events
        )
        SELECT ip_address, version_seq, action, reason, attack_category, hit_count, expires_at, actor AS created_by, recorded_at AS blocked_at
        FROM ranked WHERE rn = 1 AND action = 'quarantined'
        """,
        """
        CREATE VIEW IF NOT EXISTS v_system_settings_current AS
        WITH ranked AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY setting_key ORDER BY version_seq DESC) AS rn
            FROM system_setting_versions
        )
        SELECT setting_key AS key, setting_value AS value, actor_user_id AS updated_by_user_id, recorded_at AS updated_at
        FROM ranked WHERE rn = 1
        """,
        """
        CREATE VIEW IF NOT EXISTS v_github_connections_current AS
        WITH ranked AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY version_seq DESC) AS rn
            FROM github_connection_versions
        )
        SELECT * FROM ranked WHERE rn = 1 AND is_revoked = 0
        """,
        """
        CREATE VIEW IF NOT EXISTS v_cve_intel_current AS
        WITH ranked AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY cve_id ORDER BY version_seq DESC) AS rn
            FROM cve_intel_versions
        )
        SELECT * FROM ranked WHERE rn = 1
        """,
        """
        CREATE VIEW IF NOT EXISTS v_notifications_current AS
        WITH st AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY notification_id ORDER BY version_seq DESC) AS rn
            FROM notification_status_history
        )
        SELECT
            n.*,
            COALESCE(st.state, 'unread') AS state,
            st.recorded_at AS state_recorded_at
        FROM notifications_hub n
        LEFT JOIN st ON st.notification_id = n.id AND st.rn = 1
        """,
        """
        CREATE VIEW IF NOT EXISTS v_project_autofix_policies_current AS
        WITH ranked AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY project_id ORDER BY version_seq DESC) AS rn
            FROM project_autofix_policies
        )
        SELECT * FROM ranked WHERE rn = 1
        """,
        """
        CREATE VIEW IF NOT EXISTS v_autofix_jobs_current AS
        WITH ev AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY job_id ORDER BY version_seq DESC) AS rn
            FROM autofix_job_events
        )
        SELECT
            j.id,
            j.project_id,
            j.scan_id,
            j.trigger_source,
            j.mode,
            j.target_file,
            j.finding_ids_blob_sha256,
            j.triggered_by_user_id,
            j.created_at,
            ev.version_seq,
            COALESCE(ev.status, 'skipped') AS status,
            ev.pr_url,
            ev.pr_number,
            ev.branch_name,
            ev.base_branch,
            COALESCE(ev.actor_mode, 'oauth_bot_identity') AS actor_mode,
            COALESCE(ev.patch_count, 0) AS patch_count,
            ev.error_message,
            ev.summary_text,
            ev.recorded_at AS updated_at
        FROM autofix_jobs j
        LEFT JOIN ev ON ev.job_id = j.id AND ev.rn = 1
        """,
        """
        CREATE VIEW IF NOT EXISTS v_admin_state_timeline AS
        SELECT
            h.ledger_seq,
            h.event_id,
            h.entity_type,
            h.entity_id,
            h.version_seq,
            h.prev_status,
            h.next_status,
            h.changed_fields_json,
            h.reason,
            h.actor_user_id,
            u.email AS actor_email,
            u.display_name AS actor_name,
            h.actor_role,
            h.correlation_id,
            h.ip_address,
            h.valid_from,
            h.recorded_at,
            h.prev_hash,
            h.record_hash
        FROM entity_state_history h
        LEFT JOIN v_users_current u ON u.id = h.actor_user_id
        """,
    ]


def _pg_views_sql() -> list[str]:
    return [
        """
        CREATE OR REPLACE VIEW v_users_current AS
        SELECT
            u.id,
            idv.display_name,
            idv.username,
            idv.avatar,
            idv.email,
            cred.password_hash,
            cred.force_password_reset,
            gov.role,
            gov.status,
            gov.email_verified_at,
            gov.approved_at,
            gov.approved_by_user_id,
            gov.deactivated_at,
            login.last_login_at,
            u.created_at,
            gov.recorded_at AS updated_at
        FROM users_hub u
        JOIN (
            SELECT DISTINCT ON (user_id) * FROM user_identity_versions ORDER BY user_id, version_seq DESC
        ) idv ON idv.user_id = u.id AND NOT idv.is_tombstone
        JOIN (
            SELECT DISTINCT ON (user_id) * FROM user_credential_versions ORDER BY user_id, version_seq DESC
        ) cred ON cred.user_id = u.id
        JOIN (
            SELECT DISTINCT ON (user_id) * FROM user_governance_history ORDER BY user_id, version_seq DESC
        ) gov ON gov.user_id = u.id
        LEFT JOIN (
            SELECT user_id, MAX(recorded_at) AS last_login_at FROM user_login_events GROUP BY user_id
        ) login ON login.user_id = u.id
        """,
        """
        CREATE OR REPLACE VIEW v_projects_current AS
        SELECT
            p.id,
            p.owner_user_id,
            cfg.version_seq AS config_version_seq,
            cfg.name,
            cfg.description,
            cfg.security_level,
            cfg.criticality,
            cfg.base_url,
            cfg.notify_email_default,
            cfg.notify_in_app_default,
            cfg.sla_critical_days,
            cfg.sla_high_days,
            cfg.sla_medium_days,
            cfg.sla_low_days,
            cfg.require_suppression_approval,
            cfg.allow_developer_scans,
            cfg.scan_mode,
            cfg.scan_scope,
            cfg.fail_severity,
            CASE WHEN repo.is_unlinked THEN NULL ELSE repo.github_repo_id END AS github_repo_id,
            CASE WHEN repo.is_unlinked THEN NULL ELSE repo.github_repo_full_name END AS github_repo_full_name,
            CASE WHEN repo.is_unlinked THEN NULL ELSE repo.github_default_branch END AS github_default_branch,
            CASE WHEN repo.is_unlinked THEN NULL ELSE repo.github_html_url END AS github_html_url,
            CASE WHEN repo.is_unlinked THEN FALSE ELSE repo.auto_scan_on_push END AS auto_scan_on_push,
            CASE WHEN repo.is_unlinked THEN NULL ELSE repo.auto_scan_branch END AS auto_scan_branch,
            CASE WHEN repo.is_unlinked THEN NULL ELSE repo.github_webhook_id END AS github_webhook_id,
            CASE WHEN repo.is_unlinked THEN NULL ELSE repo.github_webhook_secret END AS github_webhook_secret,
            repo.version_seq AS repo_link_version_seq,
            p.created_at,
            cfg.recorded_at AS updated_at
        FROM projects_hub p
        JOIN (
            SELECT DISTINCT ON (project_id) * FROM project_config_versions ORDER BY project_id, version_seq DESC
        ) cfg ON cfg.project_id = p.id AND NOT cfg.is_tombstone
        LEFT JOIN (
            SELECT DISTINCT ON (project_id) * FROM project_repo_link_versions ORDER BY project_id, version_seq DESC
        ) repo ON repo.project_id = p.id
        """,
        """
        CREATE OR REPLACE VIEW v_project_members_current AS
        SELECT
            m.id,
            m.project_id,
            m.user_id,
            hist.role,
            hist.invite_status,
            hist.actor_user_id AS added_by_user_id,
            hist.invited_at,
            hist.responded_at,
            m.created_at
        FROM project_memberships m
        JOIN (
            SELECT DISTINCT ON (membership_id) * FROM project_membership_history ORDER BY membership_id, version_seq DESC
        ) hist ON hist.membership_id = m.id AND NOT hist.is_removed
        """,
        """
        CREATE OR REPLACE VIEW v_scans_current AS
        SELECT
            s.id,
            s.project_id,
            s.created_by_user_id,
            s.source,
            s.target,
            s.security_level,
            s.scan_mode,
            s.scan_scope,
            s.ref,
            s.fail_severity,
            s.notify_email,
            s.notify_in_app,
            COALESCE(st.eta_seconds, s.eta_seconds) AS eta_seconds,
            st.status,
            st.error_message,
            st.cancel_requested,
            st.raw_findings_count,
            st.correlated_findings_count,
            st.kev_findings_count,
            st.findings_count,
            st.max_risk,
            st.started_at,
            st.finished_at,
            cm.commit_sha,
            cm.commit_short,
            cm.commit_message,
            cm.commit_author,
            CASE WHEN sh.is_revoked THEN NULL ELSE sh.share_token END AS share_token,
            s.created_at
        FROM scans_hub s
        JOIN (
            SELECT DISTINCT ON (scan_id) * FROM scan_state_history ORDER BY scan_id, version_seq DESC
        ) st ON st.scan_id = s.id
        LEFT JOIN (
            SELECT DISTINCT ON (scan_id) * FROM scan_share_versions ORDER BY scan_id, version_seq DESC
        ) sh ON sh.scan_id = s.id
        LEFT JOIN (
            SELECT DISTINCT ON (scan_id) * FROM scan_commit_contexts ORDER BY scan_id, version_seq DESC
        ) cm ON cm.scan_id = s.id
        """,
        """
        CREATE OR REPLACE VIEW v_findings_current AS
        SELECT
            f.id,
            f.scan_id,
            rc.engine,
            rc.rule_id,
            rc.vuln_family,
            rc.cwe,
            rc.owasp_category,
            f.cve_id,
            f.fingerprint,
            f.title,
            f.message,
            f.severity,
            f.file_path,
            f.line_start,
            f.line_end,
            f.snippet,
            f.risk_score,
            f.confidence_level,
            f.engine_count,
            f.is_kev,
            f.kev_due_date,
            f.epss_score,
            f.epss_percentile,
            f.effective_priority_score,
            f.sla_due_at,
            f.raw_payload_sha256,
            COALESCE(wf.status, 'open') AS status,
            ai.ai_verdict,
            ai.ai_rationale,
            pr.pr_url AS remediation_pr_url,
            pr.pr_number AS remediation_pr_number,
            pr.branch_name AS remediation_branch,
            pr.pr_state AS remediation_pr_state,
            pr.recorded_at AS remediation_created_at,
            f.created_at
        FROM finding_occurrences f
        JOIN vuln_rules_catalog rc ON rc.id = f.rule_catalog_id
        LEFT JOIN (
            SELECT DISTINCT ON (finding_id) * FROM finding_workflow_history ORDER BY finding_id, version_seq DESC
        ) wf ON wf.finding_id = f.id
        LEFT JOIN (
            SELECT DISTINCT ON (finding_id) * FROM finding_ai_triages ORDER BY finding_id, version_seq DESC
        ) ai ON ai.finding_id = f.id
        LEFT JOIN (
            SELECT DISTINCT ON (finding_id) * FROM finding_remediation_prs ORDER BY finding_id, version_seq DESC
        ) pr ON pr.finding_id = f.id
        WHERE COALESCE(wf.status, 'open') <> 'superseded'
        """,
        """
        CREATE OR REPLACE VIEW v_suppressions_current AS
        SELECT * FROM (
            SELECT DISTINCT ON (suppression_id) * FROM suppression_decisions ORDER BY suppression_id, version_seq DESC
        ) s WHERE NOT s.is_tombstone
        """,
        """
        CREATE OR REPLACE VIEW v_blocked_ips_current AS
        SELECT ip_address, version_seq, action, reason, attack_category, hit_count, expires_at, actor AS created_by, recorded_at AS blocked_at
        FROM (
            SELECT DISTINCT ON (ip_address) * FROM blocked_ip_events ORDER BY ip_address, version_seq DESC
        ) b WHERE b.action = 'quarantined'
        """,
        """
        CREATE OR REPLACE VIEW v_system_settings_current AS
        SELECT setting_key AS key, setting_value AS value, actor_user_id AS updated_by_user_id, recorded_at AS updated_at
        FROM (
            SELECT DISTINCT ON (setting_key) * FROM system_setting_versions ORDER BY setting_key, version_seq DESC
        ) s
        """,
        """
        CREATE OR REPLACE VIEW v_github_connections_current AS
        SELECT * FROM (
            SELECT DISTINCT ON (user_id) * FROM github_connection_versions ORDER BY user_id, version_seq DESC
        ) g WHERE NOT g.is_revoked
        """,
        """
        CREATE OR REPLACE VIEW v_cve_intel_current AS
        SELECT DISTINCT ON (cve_id) * FROM cve_intel_versions ORDER BY cve_id, version_seq DESC
        """,
        """
        CREATE OR REPLACE VIEW v_notifications_current AS
        SELECT
            n.*,
            COALESCE(st.state, 'unread') AS state,
            st.recorded_at AS state_recorded_at
        FROM notifications_hub n
        LEFT JOIN (
            SELECT DISTINCT ON (notification_id) * FROM notification_status_history ORDER BY notification_id, version_seq DESC
        ) st ON st.notification_id = n.id
        """,
        """
        CREATE OR REPLACE VIEW v_admin_state_timeline AS
        SELECT
            h.ledger_seq,
            h.event_id,
            h.entity_type,
            h.entity_id,
            h.version_seq,
            h.prev_status,
            h.next_status,
            h.changed_fields_json,
            h.reason,
            h.actor_user_id,
            u.email AS actor_email,
            u.display_name AS actor_name,
            h.actor_role,
            h.correlation_id,
            h.ip_address,
            h.valid_from,
            h.recorded_at,
            h.prev_hash,
            h.record_hash
        FROM entity_state_history h
        LEFT JOIN v_users_current u ON u.id = h.actor_user_id
        """,
        """
        CREATE OR REPLACE VIEW v_project_autofix_policies_current AS
        SELECT DISTINCT ON (project_id) * FROM project_autofix_policies ORDER BY project_id, version_seq DESC
        """,
        """
        CREATE OR REPLACE VIEW v_autofix_jobs_current AS
        SELECT
            j.id,
            j.project_id,
            j.scan_id,
            j.trigger_source,
            j.mode,
            j.target_file,
            j.finding_ids_blob_sha256,
            j.triggered_by_user_id,
            j.created_at,
            ev.version_seq,
            COALESCE(ev.status, 'skipped') AS status,
            ev.pr_url,
            ev.pr_number,
            ev.branch_name,
            ev.base_branch,
            COALESCE(ev.actor_mode, 'oauth_bot_identity') AS actor_mode,
            COALESCE(ev.patch_count, 0) AS patch_count,
            ev.error_message,
            ev.summary_text,
            ev.recorded_at AS updated_at
        FROM autofix_jobs j
        LEFT JOIN (
            SELECT DISTINCT ON (job_id) * FROM autofix_job_events ORDER BY job_id, version_seq DESC
        ) ev ON ev.job_id = j.id
        """,
    ]


def _apply_ddl_on_conn(conn: Connection, dialect: str) -> None:
    if dialect == "postgresql":
        conn.exec_driver_sql(
            """
            CREATE OR REPLACE FUNCTION veritas_block_mutation()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION USING
                    MESSAGE = 'VERITAS immutable ledger violation: ' || TG_OP || ' forbidden on table ' || TG_TABLE_NAME,
                    ERRCODE = '42501';
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        for table in IMMUTABLE_TABLES:
            safe_tbl = _assert_ident(table)
            trig = _assert_ident(f"trg_immutable_{safe_tbl}")
            conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {trig} ON {safe_tbl}")
            conn.exec_driver_sql(
                f"CREATE TRIGGER {trig} BEFORE UPDATE OR DELETE ON {safe_tbl} "
                f"FOR EACH ROW EXECUTE FUNCTION veritas_block_mutation()"
            )
        for stmt in (
            "CREATE INDEX IF NOT EXISTS ix_brin_entity_state_recorded ON entity_state_history USING BRIN (recorded_at)",
            "CREATE INDEX IF NOT EXISTS ix_brin_audit_events_created ON audit_events USING BRIN (created_at)",
            "CREATE INDEX IF NOT EXISTS ix_brin_http_events_created ON http_request_events USING BRIN (created_at)",
            "CREATE INDEX IF NOT EXISTS ix_brin_scan_state_recorded ON scan_state_history USING BRIN (recorded_at)",
            "CREATE INDEX IF NOT EXISTS ix_brin_finding_wf_recorded ON finding_workflow_history USING BRIN (recorded_at)",
            "CREATE INDEX IF NOT EXISTS ix_brin_autofix_ev_recorded ON autofix_job_events USING BRIN (recorded_at)",
        ):
            conn.exec_driver_sql(stmt)
        for view_sql in _pg_views_sql():
            conn.exec_driver_sql(view_sql)
    else:
        for table in IMMUTABLE_TABLES:
            safe_tbl = _assert_ident(table)
            upd_trig = _assert_ident(f"trg_no_upd_{safe_tbl}")
            del_trig = _assert_ident(f"trg_no_del_{safe_tbl}")
            conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {upd_trig}")
            conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {del_trig}")
            conn.exec_driver_sql(
                f"CREATE TRIGGER {upd_trig} BEFORE UPDATE ON {safe_tbl} "
                f"BEGIN SELECT RAISE(ABORT, 'VERITAS immutable ledger: UPDATE forbidden'); END;"
            )
            conn.exec_driver_sql(
                f"CREATE TRIGGER {del_trig} BEFORE DELETE ON {safe_tbl} "
                f"BEGIN SELECT RAISE(ABORT, 'VERITAS immutable ledger: DELETE forbidden'); END;"
            )
        for view_name in V2_VIEWS:
            conn.exec_driver_sql(f"DROP VIEW IF EXISTS {_assert_ident(view_name)}")
        for view_sql in _sqlite_views_sql():
            conn.exec_driver_sql(view_sql)


def apply_v2_ledger_ddl(bind: Engine | Connection) -> None:
    """Create tables, immutable BEFORE UPDATE/DELETE triggers, BRIN indexes & current-state views."""
    Base.metadata.create_all(bind=bind)
    dialect = bind.dialect.name
    if isinstance(bind, Connection):
        _apply_ddl_on_conn(bind, dialect)
    else:
        with bind.begin() as conn:
            _apply_ddl_on_conn(conn, dialect)


def _drop_objects_on_conn(conn: Connection, dialect: str) -> None:
    for view_name in V2_VIEWS:
        safe_v = _assert_ident(view_name)
        if dialect == "postgresql":
            conn.exec_driver_sql(f"DROP VIEW IF EXISTS {safe_v} CASCADE")
        else:
            conn.exec_driver_sql(f"DROP VIEW IF EXISTS {safe_v}")
    for table in IMMUTABLE_TABLES:
        safe_tbl = _assert_ident(table)
        if dialect == "postgresql":
            trig = _assert_ident(f"trg_immutable_{safe_tbl}")
            conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {trig} ON {safe_tbl}")
        else:
            upd_trig = _assert_ident(f"trg_no_upd_{safe_tbl}")
            del_trig = _assert_ident(f"trg_no_del_{safe_tbl}")
            conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {upd_trig}")
            conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {del_trig}")


def drop_v2_ledger_objects(bind: Engine | Connection) -> None:
    """Drop views and immutability triggers before schema teardown in test resets."""
    dialect = bind.dialect.name
    if isinstance(bind, Connection):
        _drop_objects_on_conn(bind, dialect)
    else:
        with bind.begin() as conn:
            _drop_objects_on_conn(conn, dialect)


def apply_veritas_app_role_grants(engine: Engine, *, app_role: str = "veritas_app") -> None:
    """Enforce least-privilege PostgreSQL grants: INSERT+SELECT only on immutable ledger tables."""
    if engine.dialect.name != "postgresql":
        return
    role = _assert_ident(app_role)
    with engine.begin() as conn:
        conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {role}")
        for table in IMMUTABLE_TABLES:
            safe_tbl = _assert_ident(table)
            conn.exec_driver_sql(f"REVOKE ALL ON TABLE {safe_tbl} FROM {role}")
            conn.exec_driver_sql(f"GRANT SELECT, INSERT ON TABLE {safe_tbl} TO {role}")
        for table in MUTABLE_CACHE_TABLES:
            safe_tbl = _assert_ident(table)
            conn.exec_driver_sql(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {safe_tbl} TO {role}")
        for view_name in reversed(V2_VIEWS):
            safe_v = _assert_ident(view_name)
            conn.exec_driver_sql(f"GRANT SELECT ON {safe_v} TO {role}")
        conn.exec_driver_sql(
            f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}"
        )


@event.listens_for(Base.metadata, "before_drop")
def _drop_views_before_tables(target, connection, **kw):  # noqa: ARG001
    dialect = connection.dialect.name
    for view_name in V2_VIEWS:
        safe_v = _assert_ident(view_name)
        try:
            if dialect == "postgresql":
                connection.exec_driver_sql(f"DROP VIEW IF EXISTS {safe_v} CASCADE")
            else:
                connection.exec_driver_sql(f"DROP VIEW IF EXISTS {safe_v}")
        except Exception as exc:
            logger.debug("Pre-drop view skip %s: %s", safe_v, exc)
