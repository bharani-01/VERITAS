"""Normalized append-only v2 Workspace, Catalog, Scan, Finding, Governance & Notification models."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.time import utcnow
from app.models.base import Base, PortableJSON


# ============================================================================
# 1. Projects, Normalized Config Sets & Team Governance (3NF + 1NF + Append-Only)
# ============================================================================


class ProjectHub(Base):
    """Immutable project anchor. Never updated or deleted."""

    __tablename__ = "projects_hub"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    owner_user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectConfigVersion(Base):
    """Append-only project configuration, governance, SLA & scan defaults."""

    __tablename__ = "project_config_versions"
    __table_args__ = (
        UniqueConstraint("project_id", "version_seq", name="uq_project_config_version"),
        Index("ix_project_config_versions_lookup", "project_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    security_level: Mapped[str] = mapped_column(String(16), nullable=False, default="strict")
    criticality: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    notify_email_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_in_app_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    sla_critical_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    sla_high_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    sla_medium_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    sla_low_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    require_suppression_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allow_developer_scans: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scan_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="rules_plus_ai")
    scan_scope: Mapped[str] = mapped_column(String(16), nullable=False, default="full")
    fail_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="off")
    is_tombstone: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectScanEngine(Base):
    """1NF normalized engine list per project config_version_seq."""

    __tablename__ = "project_scan_engines"
    __table_args__ = (
        UniqueConstraint("project_id", "config_version_seq", "engine_name", name="uq_proj_cfg_engine"),
        Index("ix_project_scan_engines_lookup", "project_id", "config_version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False)
    config_version_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    engine_name: Mapped[str] = mapped_column(String(48), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectPathExclude(Base):
    """1NF normalized path exclusion globs per project config_version_seq."""

    __tablename__ = "project_path_excludes"
    __table_args__ = (
        UniqueConstraint("project_id", "config_version_seq", "glob_pattern", name="uq_proj_cfg_exclude"),
        Index("ix_project_path_excludes_lookup", "project_id", "config_version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False)
    config_version_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    glob_pattern: Mapped[str] = mapped_column(String(128), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectRepoLinkVersion(Base):
    """Append-only GitHub repository & webhook linkage state per project."""

    __tablename__ = "project_repo_link_versions"
    __table_args__ = (
        UniqueConstraint("project_id", "version_seq", name="uq_project_repo_link_version"),
        Index("ix_project_repo_link_lookup", "project_id", "version_seq"),
        Index("ix_project_repo_link_gh_id", "github_repo_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    github_repo_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    github_repo_full_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    github_default_branch: Mapped[str | None] = mapped_column(String(128), nullable=True)
    github_html_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    auto_scan_on_push: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auto_scan_branch: Mapped[str | None] = mapped_column(String(128), nullable=True)
    github_webhook_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    github_webhook_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_unlinked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectMonitoredBranch(Base):
    """1NF normalized watched branches per project link_version_seq (replaces monitored_branches_json)."""

    __tablename__ = "project_monitored_branches"
    __table_args__ = (
        UniqueConstraint("project_id", "link_version_seq", "branch_name", name="uq_proj_link_branch"),
        Index("ix_project_monitored_branches_lookup", "project_id", "link_version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False)
    link_version_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    branch_name: Mapped[str] = mapped_column(String(128), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectMembershipHub(Base):
    """Immutable team membership anchor for (project_id, user_id)."""

    __tablename__ = "project_memberships"
    __table_args__ = (UniqueConstraint("project_id", "user_id", name="uq_project_membership_pair"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectMembershipHistory(Base):
    """Append-only team invitation, role, acceptance/decline & removal ledger."""

    __tablename__ = "project_membership_history"
    __table_args__ = (
        UniqueConstraint("membership_id", "version_seq", name="uq_membership_version"),
        Index("ix_membership_history_lookup", "membership_id", "version_seq"),
        Index("ix_membership_history_proj_user", "project_id", "user_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    membership_id: Mapped[str] = mapped_column(ForeignKey("project_memberships.id"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="developer")
    invite_status: Mapped[str] = mapped_column(String(24), nullable=False, default="accepted")
    is_removed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    invited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    responded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# ============================================================================
# 2. Content-Addressable Blobs, Rule Taxonomy & Threat Intel Catalogs
# ============================================================================


class RawPayloadBlob(Base):
    """Content-addressable deduplicated JSON/text store (replaces repeated JSON blobs)."""

    __tablename__ = "raw_payload_blobs"

    sha256_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    media_type: Mapped[str] = mapped_column(String(64), nullable=False, default="application/json")
    payload_json: Mapped[dict | list | str | None] = mapped_column(PortableJSON, nullable=True)
    payload_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class VulnRuleCatalog(Base):
    """BCNF normalized static/dependency rule catalog."""

    __tablename__ = "vuln_rules_catalog"
    __table_args__ = (
        UniqueConstraint(
            "engine", "rule_id", "vuln_family", "cwe", "owasp_category",
            name="uq_vuln_rule_signature",
        ),
        Index("ix_vuln_rules_engine_rule", "engine", "rule_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    engine: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    rule_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    vuln_family: Mapped[str] = mapped_column(String(32), nullable=False, default="other")
    cwe: Mapped[str | None] = mapped_column(String(32), nullable=True)
    owasp_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    default_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class CveIntelVersion(Base):
    """Append-only bitemporal KEV & EPSS intelligence snapshots per CVE ID."""

    __tablename__ = "cve_intel_versions"
    __table_args__ = (
        UniqueConstraint("cve_id", "version_seq", name="uq_cve_intel_version"),
        Index("ix_cve_intel_versions_lookup", "cve_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    cve_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    kev_vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kev_product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kev_date_added: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kev_due_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kev_ransomware_use: Mapped[str | None] = mapped_column(String(64), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# ============================================================================
# 3. Scans, Commits, Findings, Triage, Suppressions & SBOMs
# ============================================================================


class ScanHub(Base):
    """Immutable scan execution anchor."""

    __tablename__ = "scans_hub"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    created_by_user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    security_level: Mapped[str] = mapped_column(String(16), nullable=False, default="strict")
    scan_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="rules_plus_ai")
    scan_scope: Mapped[str] = mapped_column(String(16), nullable=False, default="full")
    ref: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    fail_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="off")
    notify_email: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_in_app: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    eta_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class ScanEngineSelection(Base):
    """1NF engine snapshot selected for a scan."""

    __tablename__ = "scan_engine_selections"
    __table_args__ = (UniqueConstraint("scan_id", "engine_name", name="uq_scan_engine_choice"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), nullable=False, index=True)
    engine_name: Mapped[str] = mapped_column(String(48), nullable=False)


class ScanPathExcludeSnapshot(Base):
    """1NF path exclusions snapshot used by a scan."""

    __tablename__ = "scan_path_exclude_snapshots"
    __table_args__ = (UniqueConstraint("scan_id", "glob_pattern", name="uq_scan_exclude_choice"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), nullable=False, index=True)
    glob_pattern: Mapped[str] = mapped_column(String(128), nullable=False)


class ScanCommitContext(Base):
    """Append-only git commit snapshot resolved for a scan."""

    __tablename__ = "scan_commit_contexts"
    __table_args__ = (UniqueConstraint("scan_id", "version_seq", name="uq_scan_commit_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    commit_short: Mapped[str | None] = mapped_column(String(16), nullable=True)
    commit_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    commit_author: Mapped[str | None] = mapped_column(String(256), nullable=True)
    history_blob_sha256: Mapped[str | None] = mapped_column(ForeignKey("raw_payload_blobs.sha256_hash"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanShareVersion(Base):
    """Append-only share token / revocation history per scan."""

    __tablename__ = "scan_share_versions"
    __table_args__ = (
        UniqueConstraint("scan_id", "version_seq", name="uq_scan_share_version"),
        Index("ix_scan_share_versions_token", "share_token"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    share_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanStateHistory(Base):
    """Append-only scan lifecycle & summary transitions (queued -> running -> completed/failed/cancelled)."""

    __tablename__ = "scan_state_history"
    __table_args__ = (
        UniqueConstraint("scan_id", "version_seq", name="uq_scan_state_version"),
        Index("ix_scan_state_history_lookup", "scan_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued", index=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    raw_findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    correlated_findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    kev_findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_risk: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    summary_blob_sha256: Mapped[str | None] = mapped_column(ForeignKey("raw_payload_blobs.sha256_hash"), nullable=True)
    risk_summary_blob_sha256: Mapped[str | None] = mapped_column(ForeignKey("raw_payload_blobs.sha256_hash"), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    eta_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class ScanSeverityCount(Base):
    """1NF severity breakdown attached to a ScanStateHistory snapshot."""

    __tablename__ = "scan_severity_counts"
    __table_args__ = (UniqueConstraint("scan_state_id", "severity", name="uq_scan_state_sev"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_state_id: Mapped[str] = mapped_column(ForeignKey("scan_state_history.id"), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ScanLiveProgress(Base):
    """Mutable operational cache for real-time scan phase/percent/ETA log streaming."""

    __tablename__ = "scan_live_progress"

    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), primary_key=True)
    progress_json: Mapped[dict | str | None] = mapped_column(PortableJSON, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FindingOccurrence(Base):
    """Immutable finding detection event referencing BCNF rule catalog + deduplicated blob."""

    __tablename__ = "finding_occurrences"
    __table_args__ = (Index("ix_finding_occ_scan_prio", "scan_id", "effective_priority_score"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), nullable=False, index=True)
    rule_catalog_id: Mapped[str] = mapped_column(ForeignKey("vuln_rules_catalog.id"), nullable=False, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info", index=True)
    file_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    confidence_level: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    engine_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    kev_due_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    effective_priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    sla_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    raw_payload_sha256: Mapped[str | None] = mapped_column(ForeignKey("raw_payload_blobs.sha256_hash"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FindingEngineDetection(Base):
    """1NF normalized list of engines that correlated on a finding."""

    __tablename__ = "finding_engine_detections"
    __table_args__ = (UniqueConstraint("finding_id", "engine_name", name="uq_finding_engine"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    finding_id: Mapped[str] = mapped_column(ForeignKey("finding_occurrences.id"), nullable=False, index=True)
    engine_name: Mapped[str] = mapped_column(String(48), nullable=False)


class FindingWorkflowHistory(Base):
    """Append-only workflow status log (open -> triage -> fixed -> false_positive -> superseded)."""

    __tablename__ = "finding_workflow_history"
    __table_args__ = (
        UniqueConstraint("finding_id", "version_seq", name="uq_finding_workflow_version"),
        Index("ix_finding_workflow_lookup", "finding_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    finding_id: Mapped[str] = mapped_column(ForeignKey("finding_occurrences.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FindingAiTriage(Base):
    """Append-only AI verdict, rationale, and normalized countermeasures per finding."""

    __tablename__ = "finding_ai_triages"
    __table_args__ = (
        UniqueConstraint("finding_id", "version_seq", name="uq_finding_ai_version"),
        Index("ix_finding_ai_lookup", "finding_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    finding_id: Mapped[str] = mapped_column(ForeignKey("finding_occurrences.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    ai_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ai_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    countermeasures_blob_sha256: Mapped[str | None] = mapped_column(
        ForeignKey("raw_payload_blobs.sha256_hash"), nullable=True
    )
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FindingCountermeasure(Base):
    """1NF normalized countermeasure item belonging to a FindingAiTriage record."""

    __tablename__ = "finding_countermeasures"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    triage_id: Mapped[str] = mapped_column(ForeignKey("finding_ai_triages.id"), nullable=False, index=True)
    item_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    steps_json: Mapped[list | dict | str | None] = mapped_column(PortableJSON, nullable=True)


class FindingRemediationPr(Base):
    """Append-only PR link & state history for remediated findings."""

    __tablename__ = "finding_remediation_prs"
    __table_args__ = (
        UniqueConstraint("finding_id", "version_seq", name="uq_finding_pr_version"),
        Index("ix_finding_pr_lookup", "finding_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    finding_id: Mapped[str] = mapped_column(ForeignKey("finding_occurrences.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    pr_url: Mapped[str] = mapped_column(String(512), nullable=False)
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    branch_name: Mapped[str] = mapped_column(String(128), nullable=False)
    pr_state: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SuppressionDecision(Base):
    """Append-only two-person suppression governance & SLA expiration ledger."""

    __tablename__ = "suppression_decisions"
    __table_args__ = (
        UniqueConstraint("suppression_id", "version_seq", name="uq_suppression_version"),
        Index("ix_suppression_decisions_proj_fp", "project_id", "fingerprint", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    suppression_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="approved", index=True)
    suppression_type: Mapped[str] = mapped_column(String(32), nullable=False, default="false_positive")
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False)
    requested_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    reviewed_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_tombstone: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanSbomVersion(Base):
    """Append-only CycloneDX SBOM snapshot linked to deduplicated payload blob."""

    __tablename__ = "scan_sbom_versions"
    __table_args__ = (
        UniqueConstraint("scan_id", "version_seq", name="uq_scan_sbom_version"),
        Index("ix_scan_sbom_versions_lookup", "scan_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans_hub.id"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    spec_version: Mapped[str] = mapped_column(String(32), nullable=False, default="CycloneDX-1.5")
    component_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    policy_violations_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sbom_blob_sha256: Mapped[str] = mapped_column(ForeignKey("raw_payload_blobs.sha256_hash"), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanSbomLicenseCount(Base):
    """1NF normalized license bucket counts for a ScanSbomVersion."""

    __tablename__ = "scan_sbom_license_counts"
    __table_args__ = (UniqueConstraint("sbom_version_id", "license_bucket", name="uq_sbom_license_bucket"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    sbom_version_id: Mapped[str] = mapped_column(ForeignKey("scan_sbom_versions.id"), nullable=False, index=True)
    license_bucket: Mapped[str] = mapped_column(String(48), nullable=False)
    component_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class NotificationHub(Base):
    """Immutable notification delivery record."""

    __tablename__ = "notifications_hub"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users_hub.id"), nullable=False, index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans_hub.id"), nullable=True, index=True)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects_hub.id"), nullable=True, index=True)
    sender_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, default="scan", index=True)
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="normal")
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    action_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    action_label: Mapped[str | None] = mapped_column(String(64), nullable=True)
    metadata_blob_sha256: Mapped[str | None] = mapped_column(
        ForeignKey("raw_payload_blobs.sha256_hash"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class NotificationStatusHistory(Base):
    """Append-only notification read / archived lifecycle events."""

    __tablename__ = "notification_status_history"
    __table_args__ = (
        UniqueConstraint("notification_id", "version_seq", name="uq_notif_status_version"),
        Index("ix_notification_status_lookup", "notification_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    notification_id: Mapped[str] = mapped_column(ForeignKey("notifications_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    state: Mapped[str] = mapped_column(String(24), nullable=False, default="unread")  # unread | read | archived
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProjectAutofixPolicy(Base):
    """Append-only VERITAS AutoFix Bot configuration policy per project."""

    __tablename__ = "project_autofix_policies"
    __table_args__ = (
        UniqueConstraint("project_id", "version_seq", name="uq_proj_autofix_policy_ver"),
        Index("ix_proj_autofix_policy_lookup", "project_id", "version_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auto_open_pr_on_scan: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    batch_manifest_prs: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    min_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="high")
    max_prs_per_scan: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    include_sca: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    include_sast: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    include_iac: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    pr_commands_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AutofixJob(Base):
    """Immutable hub record for each VERITAS AutoFix Bot remediation job."""

    __tablename__ = "autofix_jobs"
    __table_args__ = (
        Index("ix_autofix_jobs_project_created", "project_id", "created_at"),
        Index("ix_autofix_jobs_scan", "scan_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects_hub.id"), nullable=False, index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans_hub.id"), nullable=True)
    trigger_source: Mapped[str] = mapped_column(String(32), nullable=False, default="manual_batch")
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="batch_manifest")
    target_file: Mapped[str | None] = mapped_column(String(512), nullable=True)
    finding_ids_blob_sha256: Mapped[str | None] = mapped_column(
        ForeignKey("raw_payload_blobs.sha256_hash"), nullable=True
    )
    triggered_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users_hub.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AutofixJobEvent(Base):
    """Append-only lifecycle state log for veritas-autofix PRs (opened/reused/merged/closed/skipped/failed)."""

    __tablename__ = "autofix_job_events"
    __table_args__ = (
        UniqueConstraint("job_id", "version_seq", name="uq_autofix_job_event_ver"),
        Index("ix_autofix_job_events_lookup", "job_id", "version_seq"),
        Index("ix_autofix_job_events_pr", "pr_number"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    job_id: Mapped[str] = mapped_column(ForeignKey("autofix_jobs.id"), nullable=False, index=True)
    version_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="opened", index=True)
    pr_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    branch_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    base_branch: Mapped[str | None] = mapped_column(String(128), nullable=True)
    actor_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="oauth_bot_identity")
    patch_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
