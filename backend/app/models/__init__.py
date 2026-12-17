"""SQLAlchemy v2 normalized immutable ledger ORM models."""

from app.models.base import Base
from app.models.identity_v2 import (
    AuditEvent,
    AuthSession,
    BlockedIpEvent,
    EmailDelivery,
    EmailDeliveryStatusEvent,
    GitHubConnectionVersion,
    HttpRequestEvent,
    OneTimeToken,
    SystemSettingVersion,
    UserCredentialVersion,
    UserGovernanceHistory,
    UserHub,
    UserIdentityVersion,
    UserLoginEvent,
    UserNotificationRule,
)
from app.models.ledger_v2 import EntityStateHistory
from app.models.workspace_v2 import (
    CveIntelVersion,
    FindingAiTriage,
    FindingCountermeasure,
    FindingEngineDetection,
    FindingOccurrence,
    FindingRemediationPr,
    FindingWorkflowHistory,
    NotificationHub,
    NotificationStatusHistory,
    ProjectConfigVersion,
    ProjectHub,
    ProjectMembershipHistory,
    ProjectMembershipHub,
    ProjectMonitoredBranch,
    ProjectPathExclude,
    ProjectRepoLinkVersion,
    ProjectScanEngine,
    RawPayloadBlob,
    ScanCommitContext,
    ScanEngineSelection,
    ScanHub,
    ScanLiveProgress,
    ScanPathExcludeSnapshot,
    ScanSbomLicenseCount,
    ScanSbomVersion,
    ScanSeverityCount,
    ScanShareVersion,
    ScanStateHistory,
    SuppressionDecision,
    VulnRuleCatalog,
)

__all__ = [
    "Base",
    "apply_v2_ledger_ddl",
    "drop_v2_ledger_objects",
    "UserHub",
    "UserIdentityVersion",
    "UserCredentialVersion",
    "UserGovernanceHistory",
    "UserNotificationRule",
    "UserLoginEvent",
    "GitHubConnectionVersion",
    "AuthSession",
    "OneTimeToken",
    "AuditEvent",
    "HttpRequestEvent",
    "EmailDelivery",
    "EmailDeliveryStatusEvent",
    "BlockedIpEvent",
    "SystemSettingVersion",
    "EntityStateHistory",
    "ProjectHub",
    "ProjectConfigVersion",
    "ProjectScanEngine",
    "ProjectPathExclude",
    "ProjectRepoLinkVersion",
    "ProjectMonitoredBranch",
    "ProjectMembershipHub",
    "ProjectMembershipHistory",
    "RawPayloadBlob",
    "VulnRuleCatalog",
    "CveIntelVersion",
    "ScanHub",
    "ScanEngineSelection",
    "ScanPathExcludeSnapshot",
    "ScanCommitContext",
    "ScanShareVersion",
    "ScanStateHistory",
    "ScanSeverityCount",
    "ScanLiveProgress",
    "FindingOccurrence",
    "FindingEngineDetection",
    "FindingWorkflowHistory",
    "FindingAiTriage",
    "FindingCountermeasure",
    "FindingRemediationPr",
    "SuppressionDecision",
    "ScanSbomVersion",
    "ScanSbomLicenseCount",
    "NotificationHub",
    "NotificationStatusHistory",
]


def apply_v2_ledger_ddl(bind):
    from app.db.ledger_ddl import apply_v2_ledger_ddl as _fn

    return _fn(bind)


def drop_v2_ledger_objects(bind):
    from app.db.ledger_ddl import drop_v2_ledger_objects as _fn

    return _fn(bind)
