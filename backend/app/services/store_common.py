"""Shared view projections, deduplicated blob store, and version sequence helpers for v2 ledger."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.time import utcnow
from app.models.workspace_v2 import RawPayloadBlob


def ensure_blob(
    db: Session,
    payload: Any,
    *,
    media_type: str = "application/json",
) -> RawPayloadBlob | None:
    """Persist content-addressable JSON or text blob once by SHA-256."""
    if payload is None:
        return None
    if isinstance(payload, (dict, list)):
        serialized = json.dumps(payload, sort_keys=True, default=str)
        raw_json: dict | list | None = payload
        raw_text: str | None = None
    else:
        serialized = str(payload)
        raw_json = None
        raw_text = serialized

    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    existing = db.get(RawPayloadBlob, digest)
    if existing is not None:
        return existing
    blob = RawPayloadBlob(
        sha256_hash=digest,
        media_type=media_type[:64],
        payload_json=raw_json,
        payload_text=raw_text,
        byte_size=len(serialized.encode("utf-8")),
        created_at=utcnow(),
    )
    db.add(blob)
    db.flush()
    return blob


def next_version(db: Session, col, fk_col, fk_val: str) -> int:
    current = db.scalar(select(func.max(col)).where(fk_col == fk_val))
    return int(current or 0) + 1


@dataclass
class UserView:
    id: str
    display_name: str
    username: str | None
    avatar: str
    email: str
    password_hash: str
    force_password_reset: bool
    role: str
    status: str
    email_verified_at: datetime | None
    approved_at: datetime | None
    approved_by_user_id: str | None
    deactivated_at: datetime | None
    last_login_at: datetime | None
    created_at: datetime
    updated_at: datetime
    notification_prefs: dict[str, bool] = field(default_factory=dict)

    @property
    def notification_prefs_json(self) -> str | None:
        return json.dumps(self.notification_prefs) if self.notification_prefs else None


@dataclass
class GitHubConnView:
    id: str
    user_id: str
    github_user_id: int
    github_login: str
    avatar_url: str | None
    token_encrypted: str
    refresh_token_encrypted: str | None
    token_expires_at: datetime | None
    scopes: str
    needs_reauth: bool
    connected_at: datetime
    revoked_at: datetime | None


@dataclass
class BlockedIpView:
    ip_address: str
    reason: str
    attack_category: str
    hit_count: int
    blocked_at: datetime
    expires_at: datetime | None
    created_by: str
    version_seq: int = 1


@dataclass
class SystemSettingView:
    key: str
    value: str
    updated_by_user_id: str | None
    updated_at: datetime


@dataclass
class ProjectView:
    id: str
    owner_user_id: str
    name: str
    description: str
    github_repo_id: int | None
    github_repo_full_name: str | None
    github_default_branch: str | None
    github_html_url: str | None
    security_level: str
    base_url: str | None
    criticality: str
    notify_email_default: bool
    notify_in_app_default: bool
    auto_scan_on_push: bool
    auto_scan_branch: str | None
    github_webhook_id: int | None
    github_webhook_secret: str | None
    sla_critical_days: int
    sla_high_days: int
    sla_medium_days: int
    sla_low_days: int
    require_suppression_approval: bool
    allow_developer_scans: bool
    scan_mode: str
    scan_scope: str
    fail_severity: str
    monitored_branches: list[str]
    engines: list[str]
    path_excludes: list[str]
    config_version_seq: int
    repo_link_version_seq: int | None
    created_at: datetime
    updated_at: datetime

    @property
    def monitored_branches_json(self) -> str | None:
        return json.dumps(self.monitored_branches) if self.monitored_branches else None

    @property
    def scan_options_json(self) -> str:
        return json.dumps(
            {
                "engines": self.engines,
                "path_excludes": self.path_excludes,
                "fail_severity": self.fail_severity,
                "scan_mode": self.scan_mode,
                "scan_scope": self.scan_scope,
            }
        )


@dataclass
class MemberView:
    id: str
    project_id: str
    user_id: str
    role: str
    invite_status: str
    added_by_user_id: str | None
    invited_at: datetime | None
    responded_at: datetime | None
    created_at: datetime


@dataclass
class ScanView:
    id: str
    project_id: str
    created_by_user_id: str
    target: str
    source: str
    status: str
    security_level: str
    scan_mode: str
    scan_scope: str
    ref: str | None
    commit_sha: str | None
    commit_short: str | None
    commit_message: str | None
    commit_author: str | None
    git_history: list[dict]
    share_token: str | None
    progress: dict | None
    eta_seconds: int | None
    error_message: str | None
    summary: dict | None
    risk_summary: dict | None
    raw_findings_count: int
    correlated_findings_count: int
    kev_findings_count: int
    notify_email: bool
    notify_in_app: bool
    cancel_requested: bool
    engines: list[str]
    path_excludes: list[str]
    fail_severity: str
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime

    @property
    def progress_json(self) -> str | None:
        return json.dumps(self.progress) if self.progress is not None else None

    @property
    def summary_json(self) -> str | None:
        return json.dumps(self.summary) if self.summary is not None else None

    @property
    def risk_summary_json(self) -> str | None:
        return json.dumps(self.risk_summary) if self.risk_summary is not None else None

    @property
    def git_history_json(self) -> str:
        return json.dumps(self.git_history)

    @property
    def options_json(self) -> str:
        return json.dumps(
            {
                "engines": self.engines,
                "path_excludes": self.path_excludes,
                "fail_severity": self.fail_severity,
            }
        )


@dataclass
class FindingView:
    id: str
    scan_id: str
    engine: str
    rule_id: str | None
    vuln_family: str
    cwe: str | None
    owasp_category: str | None
    cve_id: str | None
    matched_engines: list[str]
    engine_count: int
    confidence_level: str
    epss_score: float | None
    epss_percentile: float | None
    is_kev: bool
    kev_due_date: str | None
    effective_priority_score: float
    sla_due_at: datetime | None
    severity: str
    title: str
    message: str | None
    file_path: str | None
    line_start: int | None
    line_end: int | None
    snippet: str | None
    risk_score: float
    status: str
    fingerprint: str | None
    ai_verdict: str | None
    ai_rationale: str | None
    countermeasures: list[dict] | None
    remediation_pr_url: str | None
    remediation_pr_number: int | None
    remediation_branch: str | None
    remediation_pr_state: str | None
    remediation_created_at: datetime | None
    created_at: datetime
    raw_payload: Any = None

    @property
    def category(self) -> str:
        return self.vuln_family or "sast"

    @property
    def description(self) -> str:
        return self.message or ""

    @property
    def line_number(self) -> int:
        return self.line_start or 0

    @property
    def code_snippet(self) -> str | None:
        return self.snippet

    @property
    def owasp(self) -> str | None:
        return self.owasp_category

    @property
    def is_suppressed(self) -> bool:
        return self.status == "false_positive"

    @property
    def matched_engines_json(self) -> str:
        return json.dumps(self.matched_engines)

    @property
    def countermeasures_json(self) -> str | None:
        return json.dumps(self.countermeasures) if self.countermeasures is not None else None

    @property
    def raw_json(self) -> str | None:
        if self.raw_payload is None:
            return None
        return self.raw_payload if isinstance(self.raw_payload, str) else json.dumps(self.raw_payload)


@dataclass
class SuppressionView:
    id: str
    project_id: str
    fingerprint: str
    reason: str | None
    created_by_user_id: str
    status: str
    suppression_type: str
    justification: str | None
    requested_by_user_id: str | None
    reviewed_by_user_id: str | None
    reviewed_at: datetime | None
    expires_at: datetime | None
    created_at: datetime


@dataclass
class NotificationView:
    id: str
    user_id: str
    scan_id: str | None
    project_id: str | None
    sender_user_id: str | None
    category: str
    priority: str
    title: str
    body: str
    action_url: str | None
    action_label: str | None
    metadata: dict[str, Any]
    read_at: datetime | None
    archived_at: datetime | None
    created_at: datetime


@dataclass
class CveIntelView:
    cve_id: str
    is_kev: bool
    kev_vendor: str | None
    kev_product: str | None
    kev_date_added: str | None
    kev_due_date: str | None
    kev_ransomware_use: str | None
    epss_score: float | None
    epss_percentile: float | None
    updated_at: datetime


@dataclass
class SbomView:
    id: str
    scan_id: str
    project_id: str
    spec_version: str
    component_count: int
    license_summary: dict[str, int]
    policy_violations_count: int
    sbom: dict[str, Any]
    created_at: datetime

    @property
    def license_summary_json(self) -> str:
        return json.dumps(self.license_summary)

    @property
    def sbom_json(self) -> str:
        return json.dumps(self.sbom)


@dataclass
class ProjectAutofixPolicyView:
    project_id: str
    version_seq: int
    enabled: bool
    auto_open_pr_on_scan: bool
    batch_manifest_prs: bool
    min_severity: str
    max_prs_per_scan: int
    include_sca: bool
    include_sast: bool
    include_iac: bool
    pr_commands_enabled: bool
    actor_user_id: str | None
    updated_at: datetime | None


@dataclass
class AutofixJobView:
    id: str
    project_id: str
    scan_id: str | None
    trigger_source: str
    mode: str
    target_file: str | None
    finding_ids: list[str]
    triggered_by_user_id: str | None
    status: str
    pr_url: str | None
    pr_number: int | None
    branch_name: str | None
    base_branch: str | None
    actor_mode: str
    patch_count: int
    error_message: str | None
    summary_text: str | None
    version_seq: int
    created_at: datetime
    updated_at: datetime
