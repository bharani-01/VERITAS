export type Project = {
  id: string;
  name: string;
  description: string;
  github_repo_id: number | null;
  github_repo_full_name: string | null;
  github_default_branch: string | null;
  github_html_url: string | null;
  security_level?: string;
  base_url?: string | null;
  criticality?: string;
  notify_email_default?: boolean;
  notify_in_app_default?: boolean;
  auto_scan_on_push?: boolean;
  auto_scan_branch?: string | null;
  monitored_branches?: string[];
  allow_developer_scans?: boolean;
  owner_github_connected?: boolean;
  owner_github_needs_reauth?: boolean;
  can_trigger_scan?: boolean;
  scan_block_reason?: string | null;
  my_role?: "owner" | "security_lead" | "developer" | "auditor" | string;
  my_invite_status?: "pending" | "accepted" | "declined" | string;
  scan_options?: {
    engines?: string[];
    path_excludes?: string[];
    fail_severity?: string;
    scan_mode?: string;
    scan_scope?: string;
  };
  created_at: string;
  updated_at: string;
};

export type ScanProgressLog = {
  t?: string;
  msg: string;
};

export type ScanProgress = {
  phase?: string;
  label?: string;
  percent?: number;
  eta_remaining_seconds?: number | null;
  logs?: ScanProgressLog[];
  findings_so_far?: number;
};

export type GitCommit = {
  sha: string;
  short: string;
  message: string;
  author: string;
  date: string;
};

export type Scan = {
  id: string;
  project_id: string;
  project_name?: string | null;
  target: string;
  source: string;
  status: string;
  security_level?: string;
  scan_mode?: string;
  scan_scope?: string;
  ref?: string | null;
  commit_sha?: string | null;
  commit_short?: string | null;
  commit_message?: string | null;
  commit_author?: string | null;
  git_history?: GitCommit[];
  share_token?: string | null;
  shared?: boolean;
  progress?: ScanProgress | null;
  eta_seconds?: number | null;
  raw_findings_count?: number;
  correlated_findings_count?: number;
  kev_findings_count?: number;
  error_message?: string | null;
  cancel_requested?: boolean;
  summary?: {
    findings_count?: number;
    raw_findings_count?: number;
    correlated_findings_count?: number;
    deduplicated_count?: number;
    kev_count?: number;
    engine?: string;
    note?: string;
    by_severity?: Record<string, number>;
    by_family?: Record<string, number>;
    ai_status?: string;
    ai_report?: string | null;
    max_risk?: number;
    commit_short?: string;
    commit_sha?: string;
    engines?: Array<Record<string, unknown>>;
    options?: Record<string, unknown>;
    policy_failed?: boolean;
    fail_severity?: string;
  } | null;
  risk_summary?: { max_risk?: number; open_findings?: number; by_severity?: Record<string, number> } | null;
  notify_email?: boolean;
  notify_in_app?: boolean;
  options?: {
    engines?: string[];
    path_excludes?: string[];
    fail_severity?: string;
  } | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at: string;
};

export type FindingStatus = "open" | "triage" | "fixed" | "false_positive";

export type Finding = {
  id: string;
  scan_id: string;
  engine: string;
  rule_id?: string | null;
  vuln_family: string;
  cwe?: string | null;
  owasp_category?: string | null;
  severity: string;
  title: string;
  message?: string | null;
  file_path?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  snippet?: string | null;
  risk_score: number;
  status: string;
  fingerprint?: string | null;
  ai_verdict?: string | null;
  ai_rationale?: string | null;
  countermeasures?: Array<{ title?: string; steps?: string[] }> | null;
  // Phase 6A fields
  cve_id?: string | null;
  matched_engines?: string[];
  engine_count?: number;
  confidence_level?: "high" | "medium" | "low";
  epss_score?: number | null;
  epss_percentile?: number | null;
  is_kev?: boolean;
  kev_due_date?: string | null;
  effective_priority_score?: number;
  // Phase 6B fields
  sla_due_at?: string | null;
  sla_breached?: boolean;
  // Phase 6C persisted remediation PR metadata
  remediation_pr_url?: string | null;
  remediation_pr_number?: number | null;
  remediation_branch?: string | null;
  remediation_pr_state?: string | null;
  remediation_created_at?: string | null;
};


export type SbomComponent = {
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  licenses: string[];
  risk_tier: "permissive" | "weak_copyleft" | "restricted_copyleft" | "unknown" | string;
  source_file?: string;
};

export type ScanSbomResponse = {
  id: string;
  scan_id: string;
  project_id: string;
  spec_version: string;
  component_count: number;
  policy_violations_count: number;
  license_summary: {
    permissive?: number;
    weak_copyleft?: number;
    restricted_copyleft?: number;
    unknown?: number;
    by_license?: Record<string, number>;
  };
  components: SbomComponent[];
  created_at?: string | null;
};

export type GitHubStatus = {
  configured: boolean;
  missing?: string[];
  env_file_found?: boolean;
  connected: boolean;
  needs_reauth?: boolean;
  github_login: string | null;
  avatar_url: string | null;
  scopes?: string | null;
  connected_at: string | null;
};

export type GitHubRepo = {
  id: number;
  full_name: string;
  name: string;
  private: boolean;
  default_branch: string | null;
  html_url: string | null;
  description: string;
  updated_at?: string | null;
};

export type GitRef = { name: string; type: "branch" | "tag" | string };

export type WorkspaceDashboard = {
  totals: { projects: number; scans_this_week: number; open_findings?: number };
  github: GitHubStatus;
  recent_scans: Scan[];
  projects: Project[];
  charts?: {
    runs: Array<{
      id: string;
      project_id: string;
      project_name?: string | null;
      label: string;
      status: string;
      created_at: string;
      findings_count: number;
      by_severity: Record<string, number>;
      by_family: Record<string, number>;
    }>;
    open_by_severity: Record<string, number>;
    open_by_severity_by_project?: Record<string, Record<string, number>>;
    open_by_family: Record<string, number>;
    open_by_engine: Record<string, number>;
    scan_outcomes: Record<string, number>;
  };
};

export type ProjectMember = {
  id: string;
  project_id: string;
  user_id: string;
  email: string;
  username?: string | null;
  display_name?: string | null;
  avatar?: string | null;
  role: "owner" | "security_lead" | "developer" | "auditor" | string;
  invite_status?: "pending" | "accepted" | "declined" | string;
  added_by_user_id?: string | null;
  invited_at?: string | null;
  responded_at?: string | null;
  created_at: string;
};

export type WorkspaceUserMatch = {
  id: string;
  display_name: string;
  username?: string | null;
  avatar?: string | null;
  email_hint: string;
  existing_role?: string | null;
  existing_invite_status?: string | null;
};

export type PendingInviteItem = {
  id: string;
  project_id: string;
  project_name: string;
  project_description?: string;
  github_repo_full_name?: string | null;
  role: string;
  invite_status: string;
  invited_at?: string | null;
  responded_at?: string | null;
  inviter?: {
    id: string;
    display_name: string;
    username?: string | null;
    avatar?: string | null;
  } | null;
};

export type ProjectBranchInfo = {
  name: string;
  is_default: boolean;
  watched: boolean;
  latest_scan_id?: string | null;
  latest_status?: string | null;
  latest_commit_short?: string | null;
  findings_count?: number | null;
  last_scanned_at?: string | null;
};

export type ProjectBranchesResponse = {
  project_id: string;
  default_branch: string;
  monitored_branches: string[];
  branches: ProjectBranchInfo[];
  total_scans: number;
};

export type NotificationCategory =
  | "scan"
  | "alert"
  | "update"
  | "promotion"
  | "message"
  | "team_invite"
  | string;

export type AppNotificationItem = {
  id: string;
  user_id: string;
  scan_id?: string | null;
  project_id?: string | null;
  sender_user_id?: string | null;
  sender?: {
    id: string;
    display_name: string;
    username?: string | null;
    avatar?: string | null;
    role?: string;
  } | null;
  category: NotificationCategory;
  priority: "low" | "normal" | "high" | "critical" | string;
  title: string;
  body: string;
  action_url?: string | null;
  action_label?: string | null;
  metadata?: Record<string, unknown>;
  read_at?: string | null;
  archived_at?: string | null;
  created_at?: string | null;
};

export type NotificationListResponse = {
  items: AppNotificationItem[];
  unread_count: number;
  category_counts: Record<string, number>;
  total: number;
};

export type NotificationPreferences = {
  notify_on_scan_started: boolean;
  notify_on_scan_completed: boolean;
  notify_on_scan_failed: boolean;
  notify_on_critical_findings: boolean;
  receive_admin_updates: boolean;
  receive_admin_promotions: boolean;
  receive_admin_alerts: boolean;
};

export type AdminNotificationHistoryItem = {
  batch_id: string;
  title: string;
  body: string;
  category: string;
  priority: string;
  audience: string;
  action_url?: string | null;
  sender?: {
    id: string;
    display_name: string;
    username?: string | null;
    avatar?: string | null;
    role?: string;
  } | null;
  recipient_count: number;
  read_count: number;
  created_at?: string | null;
};

export type FindingSuppressionItem = {
  id: string;
  project_id: string;
  fingerprint: string;
  reason?: string | null;
  status: "pending_approval" | "approved" | "rejected" | "expired" | string;
  suppression_type: "false_positive" | "risk_accepted" | "compensating_control" | string;
  justification?: string | null;
  created_by_user_id: string;
  requested_by_user_id?: string | null;
  reviewed_by_user_id?: string | null;
  reviewed_at?: string | null;
  expires_at?: string | null;
  created_at: string;
};

export type ComplianceControlResult = {
  control_id: string;
  title: string;
  description: string;
  status: "pass" | "warn" | "fail";
  finding_count: number;
  finding_counts: Record<string, number>;
  sample_findings: Array<{
    id: string;
    title: string;
    severity: string;
    cwe?: string | null;
    cve_id?: string | null;
    is_kev?: boolean;
    file_path?: string | null;
  }>;
};

export type ComplianceFrameworkReport = {
  name: string;
  readiness_score: number;
  verdict: string;
  pass_count: number;
  warn_count: number;
  fail_count: number;
  total_controls: number;
  controls: ComplianceControlResult[];
};

export type ScanComplianceResponse = {
  scan_id: string;
  project_id: string;
  project_name: string;
  target: string;
  commit_sha?: string | null;
  evaluated_at: string;
  overall_readiness_score: number;
  overall_verdict: string;
  total_open_findings: number;
  total_suppressed_findings: number;
  kev_open_count: number;
  total_overdue_sla: number;
  pending_suppressions_count: number;
  sbom_verified: boolean;
  sbom_component_count: number;
  sbom_policy_violations: number;
  frameworks: {
    owasp_top_10: ComplianceFrameworkReport;
    soc2: ComplianceFrameworkReport;
    iso27001: ComplianceFrameworkReport;
  };
};

export type FindingFixPlan = {
  finding_id: string;
  scan_id: string;
  project_id: string;
  branch_name: string;
  commit_message: string;
  pr_title: string;
  pr_body: string;
  unified_diff: string;
  can_open_pr?: boolean;
  remediation_pr_url?: string | null;
  remediation_pr_number?: number | null;
  remediation_pr_state?: string | null;
  remediation_branch?: string | null;
};

export type FindingFixPrResult = {
  finding_id: string;
  scan_id: string;
  project_id: string;
  pr_url: string;
  pr_number: number;
  pr_state: string;
  branch_name: string;
  base_branch: string;
  target_file: string;
  patch_mode: string;
  actor_mode?: string;
  reused_existing?: boolean;
  commit_message: string;
  pr_title: string;
  pr_body: string;
  unified_diff: string;
  finding?: Finding;
};

export type AutofixBotSummary = {
  bot_name: string;
  bot_email: string;
  github_app_configured: boolean;
  github_app_slug: string | null;
  install_url: string | null;
  default_mode: string;
  totals: {
    jobs: number;
    open_prs: number;
    merged_prs: number;
    patched_findings: number;
  };
};

export type ProjectAutofixPolicy = {
  project_id: string;
  project_name?: string | null;
  github_repo_full_name?: string | null;
  github_default_branch?: string | null;
  my_role?: string | null;
  version_seq: number;
  enabled: boolean;
  auto_open_pr_on_scan: boolean;
  batch_manifest_prs: boolean;
  min_severity: "critical" | "high" | "medium" | "low" | string;
  max_prs_per_scan: number;
  include_sca: boolean;
  include_sast: boolean;
  include_iac: boolean;
  pr_commands_enabled: boolean;
  actor_user_id: string | null;
  updated_at: string | null;
};

export type AutofixJob = {
  id: string;
  project_id: string;
  project_name?: string | null;
  scan_id: string;
  trigger_source: string;
  mode: string;
  target_file: string | null;
  finding_ids: string[];
  triggered_by_user_id: string | null;
  status: string;
  pr_url: string | null;
  pr_number: number | null;
  branch_name: string | null;
  base_branch: string | null;
  actor_mode: string;
  patch_count: number;
  error_message: string | null;
  summary_text: string | null;
  created_at: string | null;
  updated_at: string | null;
};

export type AutofixStatusResponse = {
  bot: AutofixBotSummary;
  policies: ProjectAutofixPolicy[];
  jobs: AutofixJob[];
};

export type AutofixRunResult = {
  project_id: string;
  scan_id: string;
  trigger_source: string;
  eligible_count: number;
  patched_findings_count: number;
  prs_opened: number;
  prs_reused: number;
  prs_failed: number;
  jobs: AutofixJob[];
};

export type BlockedIpEntry = {
  ip_address: string;
  reason: string;
  attack_category: string;
  hit_count: number;
  blocked_at?: string | null;
  expires_at?: string | null;
  created_by: string;
  active: boolean;
};


