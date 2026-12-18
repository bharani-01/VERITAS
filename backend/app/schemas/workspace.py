from __future__ import annotations

from pydantic import BaseModel, Field


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    github_repo_id: int | None = None
    security_level: str = "strict"
    auto_scan_on_push: bool = False
    auto_scan_branch: str | None = Field(default=None, max_length=128)
    monitored_branches: list[str] | None = None
    allow_developer_scans: bool = False


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    github_repo_id: int | None = None
    clear_github: bool = False
    security_level: str | None = None
    base_url: str | None = Field(default=None, max_length=512)
    criticality: str | None = None
    notify_email_default: bool | None = None
    notify_in_app_default: bool | None = None
    auto_scan_on_push: bool | None = None
    auto_scan_branch: str | None = Field(default=None, max_length=128)
    monitored_branches: list[str] | None = None
    allow_developer_scans: bool = False
    scan_options: dict | None = None
    sla_critical_days: int | None = None
    sla_high_days: int | None = None
    sla_medium_days: int | None = None
    sla_low_days: int | None = None
    require_suppression_approval: bool | None = None
    allow_developer_scans: bool | None = None


class ScanCreate(BaseModel):
    target: str | None = Field(default=None, min_length=1, max_length=512)
    security_level: str | None = None
    scan_mode: str | None = None
    scan_scope: str | None = None
    notify_email: bool | None = None
    notify_in_app: bool | None = None
    ref: str | None = Field(default=None, max_length=128)
    refs: list[str] | None = None
    engines: list[str] | None = None
    path_excludes: list[str] | None = None
    fail_severity: str | None = None  # off | critical | high | medium


class FindingStatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=16)


class FindingSuppressCreate(BaseModel):
    reason: str | None = Field(default=None, max_length=512)


class FindingStatusPatch(BaseModel):
    status: str = "false_positive"
    suppress: bool = False
    reason: str | None = Field(default=None, max_length=512)
    suppression_type: str = Field(
        default="false_positive",
        pattern="^(false_positive|risk_accepted|compensating_control)$",
    )
    justification: str | None = Field(default=None, max_length=2000)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    request_approval: bool = False


class ProjectMemberIn(BaseModel):
    email: str | None = Field(default=None, max_length=255)
    username: str | None = Field(default=None, max_length=128)
    user_id: str | None = Field(default=None, max_length=64)
    role: str = Field(pattern="^(security_lead|developer|auditor)$")
    require_acceptance: bool = False


class ProjectMemberUpdate(BaseModel):
    role: str = Field(pattern="^(security_lead|developer|auditor)$")
    resend_invite: bool = False


class ProjectMemberRespondIn(BaseModel):
    decision: str = Field(pattern="^(accepted|declined)$")


class NotificationPrefsUpdate(BaseModel):
    notify_on_scan_started: bool | None = None
    notify_on_scan_completed: bool | None = None
    notify_on_scan_failed: bool | None = None
    notify_on_critical_findings: bool | None = None
    receive_admin_updates: bool | None = None
    receive_admin_promotions: bool | None = None
    receive_admin_alerts: bool | None = None


class AdminNotificationCreate(BaseModel):
    category: str = Field(default="update", pattern="^(update|promotion|alert|message)$")
    priority: str = Field(default="normal", pattern="^(low|normal|high|critical)$")
    audience: str = Field(default="all", pattern="^(all|selected)$")
    user_ids: list[str] | None = None
    emails: list[str] | None = None
    title: str = Field(min_length=1, max_length=256)
    body: str = Field(min_length=1, max_length=4000)
    action_url: str | None = Field(default=None, max_length=512)
    action_label: str | None = Field(default=None, max_length=64)
    send_email: bool = False


class SuppressionReviewIn(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")
    review_note: str | None = Field(default=None, max_length=512)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class GitHubLinkRepoIn(BaseModel):
    github_repo_id: int


class FindingFixPrCreate(BaseModel):
    unified_diff: str | None = Field(default=None, max_length=65536)
    branch_name: str | None = Field(default=None, max_length=128)
    commit_message: str | None = Field(default=None, max_length=512)
    pr_title: str | None = Field(default=None, max_length=256)
    pr_body: str | None = Field(default=None, max_length=32768)
    base_branch: str | None = Field(default=None, max_length=128)


class ProjectAutofixPolicyUpdate(BaseModel):
    enabled: bool | None = None
    auto_open_pr_on_scan: bool | None = None
    batch_manifest_prs: bool | None = None
    min_severity: str | None = Field(default=None, pattern="^(critical|high|medium|low)$")
    max_prs_per_scan: int | None = Field(default=None, ge=1, le=10)
    include_sca: bool | None = None
    include_sast: bool | None = None
    include_iac: bool | None = None
    pr_commands_enabled: bool | None = None


class AutofixRunIn(BaseModel):
    scan_id: str | None = Field(default=None, max_length=64)
    min_severity: str | None = Field(default=None, pattern="^(critical|high|medium|low)$")
    max_prs: int | None = Field(default=None, ge=1, le=10)

