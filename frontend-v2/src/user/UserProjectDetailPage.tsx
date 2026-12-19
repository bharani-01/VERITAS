import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  RiAddLine,
  RiArrowDownSLine,
  RiArrowLeftLine,
  RiArrowRightLine,
  RiArrowRightSLine,
  RiBugLine,
  RiCheckLine,
  RiCloseLine,
  RiDeleteBinLine,
  RiEqualizerLine,
  RiExternalLinkLine,
  RiGitBranchLine,
  RiGitCommitLine,
  RiGitMergeLine,
  RiGithubFill,
  RiNotification3Line,
  RiPlayFill,
  RiRadarLine,
  RiShieldCheckLine,
  RiTeamLine,
} from "@remixicon/react";
import { GitHubBotInstallPrompt } from "@/components/GitHubBotInstallPrompt";
import {
  AlertBanner,
  Badge,
  Button,
  ButtonLink,
  ConfirmButton,
  CopyButton,
  DataTableCard,
  EmptyState,
  KpiGrid,
  Modal,
  PageHeader,
  PageLoader,
  Panel,
  SearchField,
  SelectField,
  SeverityBadge,
  Spinner,
  StatusDot,
  SuccessBadge,
  Tabs,
  TextArea,
  TextField,
  useToast,
  type BadgeTone,
  type KpiItem,
} from "@/design-system";
import { api } from "@/lib/api";
import { avatarUrl, formatStatus } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import {
  findingsCountLabel,
  formatScanDuration,
  relativeTime,
  scanHeadline,
  scanTriggerLabel,
  shortCommit,
} from "@/lib/scanDisplay";
import { useWorkspaceWs } from "@/lib/useWorkspaceWs";
import type {
  Finding,
  FindingSuppressionItem,
  GitRef,
  Project,
  ProjectBranchesResponse,
  ProjectMember,
  Scan,
  WorkspaceUserMatch,
} from "@/lib/workspace";
import { cx } from "@/utils/cx";
import { BranchSwitcher } from "./BranchSwitcher";
import { ProjectSwitcher } from "./ProjectSwitcher";

const ALL_ENGINE_CATALOG = [
  { key: "gitleaks", label: "Secrets Detection", category: "Credentials" },
  { key: "osv", label: "Dependency Advisory", category: "Packages" },
  { key: "semgrep", label: "Static Code Analysis", category: "App code" },
  { key: "trufflehog", label: "Deep Secret Audit", category: "History & keys" },
  { key: "detect_secrets", label: "Secret Heuristics", category: "Entropy" },
  { key: "trivy", label: "Deep Supply Chain", category: "Containers & SCA" },
  { key: "pip_audit", label: "Python Packages", category: "PyPI audit" },
  { key: "checkov", label: "Infrastructure as Code", category: "Cloud & IaC" },
  { key: "bandit", label: "Python Code Rules", category: "Python AST" },
  { key: "njsscan", label: "JavaScript & Node", category: "JS / Node rules" },
  { key: "hadolint", label: "Dockerfile Security", category: "Containers" },
  { key: "shellcheck", label: "Shell Script Rules", category: "Shell & CI" },
  { key: "zizmor", label: "GitHub Actions Audit", category: "CI/CD Security" },
  { key: "actionlint", label: "Workflow Linting", category: "CI/CD Pipelines" },
  { key: "kube_linter", label: "Kubernetes Policies", category: "Containers & K8s" },
  { key: "tflint", label: "Terraform Rules", category: "Terraform HCL" },
] as const;

type EngineKey = (typeof ALL_ENGINE_CATALOG)[number]["key"];
type EnginesMap = Record<EngineKey, boolean>;

const CORE_ENGINE_KEYS = new Set<EngineKey>(["gitleaks", "osv", "semgrep"]);

function buildEnginesMap(enabledKeys?: Iterable<string> | null): EnginesMap {
  const chosen = enabledKeys ? new Set(enabledKeys) : null;
  const result = {} as EnginesMap;
  for (const item of ALL_ENGINE_CATALOG) {
    result[item.key] = chosen ? chosen.has(item.key) : true;
  }
  return result;
}

function selectedEngineNames(map: EnginesMap): EngineKey[] {
  return ALL_ENGINE_CATALOG.filter((item) => map[item.key]).map((item) => item.key);
}

type OptionsSnapshot = {
  securityLevel: "basic" | "standard" | "strict";
  scanScope: "full" | "changed";
  scanMode: "rules_only" | "rules_plus_ai";
  engines: EngineKey[];
  pathExcludes: string;
  failSeverity: "off" | "critical" | "high" | "medium";
  notifyInApp: boolean;
  notifyEmail: boolean;
  autoScan: boolean;
  autoBranch: string;
  baseUrl: string;
  requireSuppressionApproval: boolean;
  allowDeveloperScans: boolean;
  slaCriticalDays: number;
  slaHighDays: number;
};

type OptionDiff = {
  label: string;
  from: string;
  to: string;
};

type CompareResult = {
  counts: { added: number; removed: number; unchanged: number };
  added: Finding[];
  removed: Finding[];
  unchanged_count: number;
};

function formatDepth(v: "basic" | "standard" | "strict") {
  return v[0].toUpperCase() + v.slice(1);
}
function formatScope(v: "full" | "changed") {
  return v === "changed" ? "Changed files only" : "Full repository";
}
function formatMode(v: "rules_only" | "rules_plus_ai") {
  return v === "rules_plus_ai" ? "Rules + AI" : "Rules only";
}
function formatNotify(inApp: boolean, email: boolean) {
  const parts: string[] = [];
  if (inApp) parts.push("In-app");
  if (email) parts.push("Email");
  return parts.length ? parts.join(" + ") : "Disabled";
}
function formatFailPolicy(v: "off" | "critical" | "high" | "medium") {
  return v === "off" ? "Off" : `Fail ≥ ${v}`;
}
function normalizeExcludes(text: string): string {
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 40)
    .join(", ");
}

function scanStatusTone(status: string): "green" | "yellow" | "blue" | "rose" | "neutral" {
  const s = status.toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "blue";
}

function inviteStatusTone(status: string): BadgeTone {
  if (status === "accepted") return "success";
  if (status === "declined") return "critical";
  return "medium";
}

/** Project-scoped workspace: scans, 16-engine options, compare diff, RBAC & suppressions. */
export function UserProjectDetailPage() {
  const { projectId } = useParams();
  const navigate = useNavigate();
  const { push } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedBranch = searchParams.get("branch") || "all";

  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [branchInfo, setBranchInfo] = useState<ProjectBranchesResponse | null>(null);
  const [branchesLoading, setBranchesLoading] = useState(false);
  const [enteringScanIds, setEnteringScanIds] = useState<string[]>([]);

  const [target, setTarget] = useState("");
  const [scanMode, setScanMode] = useState<"rules_only" | "rules_plus_ai">("rules_plus_ai");
  const [scanScope, setScanScope] = useState<"full" | "changed">("full");
  const [securityLevel, setSecurityLevel] = useState<"basic" | "standard" | "strict">("strict");
  const [engines, setEngines] = useState<EnginesMap>(() => buildEnginesMap());
  const [pathExcludes, setPathExcludes] = useState("node_modules/**\nvendor/**\ndist/**");
  const [failSeverity, setFailSeverity] = useState<"off" | "critical" | "high" | "medium">("off");
  const [scanRef, setScanRef] = useState("");
  const [gitRefs, setGitRefs] = useState<GitRef[]>([]);
  const [notifyEmail, setNotifyEmail] = useState(true);
  const [notifyInApp, setNotifyInApp] = useState(true);
  const [showOptions, setShowOptions] = useState(false);
  const [showDeepAdvanced, setShowDeepAdvanced] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [scanBranchStrategy, setScanBranchStrategy] = useState<"single" | "multi">("single");
  const [multiBranchSelection, setMultiBranchSelection] = useState<string[]>([]);
  const [customMultiBranch, setCustomMultiBranch] = useState("");
  const [saveConfirmOpen, setSaveConfirmOpen] = useState(false);
  const [autoScan, setAutoScan] = useState(false);
  const [autoBranch, setAutoBranch] = useState("");
  const [monitoredBranches, setMonitoredBranches] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ghNeedsReauth, setGhNeedsReauth] = useState(false);
  const [optionsBusy, setOptionsBusy] = useState(false);
  const [optionsSaved, setOptionsSaved] = useState(false);
  const [refsLoading, setRefsLoading] = useState(false);
  const [baseUrl, setBaseUrl] = useState("");
  const [requireSuppressionApproval, setRequireSuppressionApproval] = useState(false);
  const [allowDeveloperScans, setAllowDeveloperScans] = useState(false);
  const [slaCriticalDays, setSlaCriticalDays] = useState(7);
  const [slaHighDays, setSlaHighDays] = useState(14);
  const [savedSnapshot, setSavedSnapshot] = useState<OptionsSnapshot | null>(null);

  const [members, setMembers] = useState<ProjectMember[]>([]);
  const [suppressions, setSuppressions] = useState<FindingSuppressionItem[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"security_lead" | "developer" | "auditor">("developer");
  const [userMatches, setUserMatches] = useState<WorkspaceUserMatch[]>([]);
  const [searchingUsers, setSearchingUsers] = useState(false);
  const [selectedInvitee, setSelectedInvitee] = useState<WorkspaceUserMatch | null>(null);
  const [inviteBusy, setInviteBusy] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [inviteNotice, setInviteNotice] = useState<string | null>(null);
  const [memberActionBusyId, setMemberActionBusyId] = useState<string | null>(null);
  const [suppressionError, setSuppressionError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<"scans" | "governance">("scans");
  const [scanSearch, setScanSearch] = useState("");

  // Compare scans modal state
  const [compareOpen, setCompareOpen] = useState(false);
  const [compareA, setCompareA] = useState("");
  const [compareB, setCompareB] = useState("");
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [compareResult, setCompareResult] = useState<CompareResult | null>(null);

  const knownScanIdsRef = useRef<Set<string>>(new Set());
  const initialScansLoadedRef = useRef(false);
  const enterTimersRef = useRef<number[]>([]);

  useDocumentTitle(project ? `${project.name} · VERITAS` : "Project · VERITAS");

  const hydrateOptionsFromProject = useCallback((p: Project) => {
    const nextBaseUrl = p.base_url || "";
    const pRec = p as unknown as Record<string, unknown>;
    const nextRequireApproval = Boolean(pRec.require_suppression_approval);
    const nextAllowDevScans = Boolean(p.allow_developer_scans);
    const nextSlaCritical = Number(pRec.sla_critical_days ?? 7);
    const nextSlaHigh = Number(pRec.sla_high_days ?? 14);
    const nextNotifyEmail = p.notify_email_default != null ? !!p.notify_email_default : true;
    const nextNotifyInApp = p.notify_in_app_default != null ? !!p.notify_in_app_default : true;
    const nextAutoScan = !!p.auto_scan_on_push;
    const nextAutoBranch = p.auto_scan_branch || p.github_default_branch || "";
    const nextLevel: "basic" | "standard" | "strict" =
      p.security_level === "basic" || p.security_level === "standard" || p.security_level === "strict"
        ? p.security_level
        : "strict";

    const opts = p.scan_options;
    const nextEnginesMap = buildEnginesMap(opts?.engines?.length ? opts.engines : null);
    const nextPathExcludes = opts?.path_excludes?.length
      ? opts.path_excludes.join("\n")
      : "node_modules/**\nvendor/**\ndist/**";
    const nextFail: "off" | "critical" | "high" | "medium" =
      opts?.fail_severity === "critical" || opts?.fail_severity === "high" || opts?.fail_severity === "medium"
        ? opts.fail_severity
        : "off";
    const nextMode: "rules_only" | "rules_plus_ai" = opts?.scan_mode === "rules_only" ? "rules_only" : "rules_plus_ai";
    const nextScope: "full" | "changed" = opts?.scan_scope === "changed" ? "changed" : "full";

    setBaseUrl(nextBaseUrl);
    setRequireSuppressionApproval(nextRequireApproval);
    setAllowDeveloperScans(nextAllowDevScans);
    setSlaCriticalDays(nextSlaCritical);
    setSlaHighDays(nextSlaHigh);
    setNotifyEmail(nextNotifyEmail);
    setNotifyInApp(nextNotifyInApp);
    setAutoScan(nextAutoScan);
    setAutoBranch(nextAutoBranch);
    setMonitoredBranches(
      Array.isArray(p.monitored_branches) && p.monitored_branches.length
        ? p.monitored_branches
        : nextAutoBranch
          ? [nextAutoBranch]
          : [],
    );
    setSecurityLevel(nextLevel);
    setEngines(nextEnginesMap);
    setPathExcludes(nextPathExcludes);
    setFailSeverity(nextFail);
    setScanMode(nextMode);
    setScanScope(nextScope);
    if (p.github_default_branch) {
      setScanRef((prev) => prev || p.github_default_branch || "");
    }

    setSavedSnapshot({
      securityLevel: nextLevel,
      scanScope: nextScope,
      scanMode: nextMode,
      engines: selectedEngineNames(nextEnginesMap),
      pathExcludes: normalizeExcludes(nextPathExcludes),
      failSeverity: nextFail,
      notifyInApp: nextNotifyInApp,
      notifyEmail: nextNotifyEmail,
      autoScan: nextAutoScan,
      autoBranch: nextAutoBranch,
      baseUrl: nextBaseUrl.trim(),
      requireSuppressionApproval: nextRequireApproval,
      allowDeveloperScans: nextAllowDevScans,
      slaCriticalDays: nextSlaCritical,
      slaHighDays: nextSlaHigh,
    });
  }, []);

  const load = useCallback(
    async (opts?: { hydrateForm?: boolean }) => {
      if (!projectId) return;
      const hydrateForm = Boolean(opts?.hydrateForm);
      const [proj, scanData, gh] = await Promise.all([
        api<{ project: Project }>(`/workspace/projects/${projectId}`),
        api<{ items: Scan[] }>(`/workspace/projects/${projectId}/scans`),
        api<{ needs_reauth?: boolean; connected?: boolean }>("/workspace/github/status").catch(
          () => ({ needs_reauth: false, connected: false }),
        ),
      ]);
      setProject(proj.project);
      const items = scanData.items || [];
      if (!initialScansLoadedRef.current) {
        knownScanIdsRef.current = new Set(items.map((s) => s.id));
        initialScansLoadedRef.current = true;
        setScans(items);
      } else {
        const fresh = items.filter((s) => !knownScanIdsRef.current.has(s.id)).map((s) => s.id);
        knownScanIdsRef.current = new Set(items.map((s) => s.id));
        setScans(items);
        if (fresh.length) {
          setEnteringScanIds((prev) => [...new Set([...fresh, ...prev])]);
          const timer = window.setTimeout(() => {
            setEnteringScanIds((prev) => prev.filter((id) => !fresh.includes(id)));
          }, 700);
          enterTimersRef.current.push(timer);
        }
      }
      setGhNeedsReauth(Boolean(gh.needs_reauth));
      if (hydrateForm) hydrateOptionsFromProject(proj.project);

      api<{ items: ProjectMember[] }>(`/workspace/projects/${projectId}/members`)
        .then((m) => setMembers(m.items || []))
        .catch(() => {});
      api<{ items: FindingSuppressionItem[] }>(`/workspace/projects/${projectId}/suppressions`)
        .then((s) => setSuppressions(s.items || []))
        .catch(() => {});
      setBranchesLoading(true);
      api<ProjectBranchesResponse>(`/workspace/projects/${projectId}/branches`)
        .then((b) => setBranchInfo(b))
        .catch(() => {})
        .finally(() => setBranchesLoading(false));
    },
    [projectId, hydrateOptionsFromProject],
  );

  useEffect(() => {
    initialScansLoadedRef.current = false;
    knownScanIdsRef.current = new Set();
    setEnteringScanIds([]);
    setScans([]);
    setProject(null);
    setBranchInfo(null);
    setError(null);
    load({ hydrateForm: true }).catch((err: Error) => setError(err.message));
    return () => {
      enterTimersRef.current.forEach((t) => window.clearTimeout(t));
      enterTimersRef.current = [];
    };
  }, [load]);

  useEffect(() => {
    if (!projectId || activeTab !== "governance" || selectedInvitee) {
      if (selectedInvitee) setUserMatches([]);
      return;
    }
    const q = inviteEmail.trim();
    if (!q) {
      setUserMatches([]);
      setSearchingUsers(false);
      return;
    }
    let cancelled = false;
    setSearchingUsers(true);
    const t = window.setTimeout(() => {
      api<{ items: WorkspaceUserMatch[] }>(
        `/workspace/users/search?q=${encodeURIComponent(q)}&project_id=${encodeURIComponent(projectId)}&limit=8`,
      )
        .then((res) => {
          if (!cancelled) setUserMatches(res.items || []);
        })
        .catch(() => {
          if (!cancelled) setUserMatches([]);
        })
        .finally(() => {
          if (!cancelled) setSearchingUsers(false);
        });
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(t);
    };
  }, [inviteEmail, projectId, activeTab, selectedInvitee]);

  useWorkspaceWs(
    Boolean(projectId),
    (updatedScan) => {
      if (updatedScan.project_id !== projectId) return;
      setScans((prev) => {
        const exists = prev.some((s) => s.id === updatedScan.id);
        return exists ? prev.map((s) => (s.id === updatedScan.id ? updatedScan : s)) : [updatedScan, ...prev];
      });
      if (updatedScan.status === "completed" || updatedScan.status === "failed" || updatedScan.status === "cancelled") {
        void load({ hydrateForm: false }).catch(() => undefined);
      }
    },
    undefined,
    (ev) => {
      if (ev.type === "project_members_updated" && ev.project_id === projectId && projectId) {
        api<{ items: ProjectMember[] }>(`/workspace/projects/${projectId}/members`)
          .then((m) => setMembers(m.items || []))
          .catch(() => {});
      }
    },
  );

  useEffect(() => {
    if (!showOptions || !projectId || !project?.github_repo_full_name) return;
    let cancelled = false;
    setRefsLoading(true);
    api<{ branches: GitRef[]; tags: GitRef[] }>(`/workspace/projects/${projectId}/git-refs`)
      .then((res) => {
        if (!cancelled) setGitRefs([...(res.branches || []), ...(res.tags || [])]);
      })
      .catch(() => {
        if (!cancelled) setGitRefs([]);
      })
      .finally(() => {
        if (!cancelled) setRefsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [showOptions, projectId, project?.github_repo_full_name]);

  const activeEnginesList = useMemo(() => selectedEngineNames(engines), [engines]);

  const pendingChanges = useMemo<OptionDiff[]>(() => {
    if (!savedSnapshot) return [];
    const diffs: OptionDiff[] = [];
    if (savedSnapshot.securityLevel !== securityLevel) {
      diffs.push({ label: "Scan depth", from: formatDepth(savedSnapshot.securityLevel), to: formatDepth(securityLevel) });
    }
    if (savedSnapshot.scanScope !== scanScope) {
      diffs.push({ label: "Scan scope", from: formatScope(savedSnapshot.scanScope), to: formatScope(scanScope) });
    }
    if (savedSnapshot.scanMode !== scanMode) {
      diffs.push({ label: "Scan mode", from: formatMode(savedSnapshot.scanMode), to: formatMode(scanMode) });
    }
    if (savedSnapshot.engines.join(",") !== activeEnginesList.join(",")) {
      diffs.push({
        label: "Security modules",
        from: `${savedSnapshot.engines.length}/${ALL_ENGINE_CATALOG.length}`,
        to: `${activeEnginesList.length}/${ALL_ENGINE_CATALOG.length}`,
      });
    }
    if (savedSnapshot.failSeverity !== failSeverity) {
      diffs.push({ label: "Severity gate", from: formatFailPolicy(savedSnapshot.failSeverity), to: formatFailPolicy(failSeverity) });
    }
    if (savedSnapshot.notifyInApp !== notifyInApp || savedSnapshot.notifyEmail !== notifyEmail) {
      diffs.push({
        label: "Notifications",
        from: formatNotify(savedSnapshot.notifyInApp, savedSnapshot.notifyEmail),
        to: formatNotify(notifyInApp, notifyEmail),
      });
    }
    if (savedSnapshot.pathExcludes !== normalizeExcludes(pathExcludes)) {
      diffs.push({ label: "Path excludes", from: savedSnapshot.pathExcludes || "None", to: normalizeExcludes(pathExcludes) || "None" });
    }
    if (project?.github_repo_full_name && (savedSnapshot.autoScan !== autoScan || savedSnapshot.autoBranch !== autoBranch)) {
      diffs.push({
        label: "Auto-scan push",
        from: savedSnapshot.autoScan ? savedSnapshot.autoBranch : "Off",
        to: autoScan ? autoBranch || "Default branch" : "Off",
      });
    }
    if (savedSnapshot.baseUrl !== baseUrl.trim()) {
      diffs.push({ label: "Live Web URL (DAST)", from: savedSnapshot.baseUrl || "None", to: baseUrl.trim() || "None" });
    }
    if (
      savedSnapshot.requireSuppressionApproval !== requireSuppressionApproval ||
      savedSnapshot.allowDeveloperScans !== allowDeveloperScans ||
      savedSnapshot.slaCriticalDays !== slaCriticalDays ||
      savedSnapshot.slaHighDays !== slaHighDays
    ) {
      diffs.push({
        label: "Governance & SLA",
        from: `${savedSnapshot.requireSuppressionApproval ? "2-person approval" : "Standard"} · SLA ${savedSnapshot.slaCriticalDays}d/${savedSnapshot.slaHighDays}d`,
        to: `${requireSuppressionApproval ? "2-person approval" : "Standard"} · SLA ${slaCriticalDays}d/${slaHighDays}d`,
      });
    }
    return diffs;
  }, [
    savedSnapshot,
    securityLevel,
    scanScope,
    scanMode,
    activeEnginesList,
    failSeverity,
    notifyInApp,
    notifyEmail,
    pathExcludes,
    autoScan,
    autoBranch,
    project,
    baseUrl,
    requireSuppressionApproval,
    allowDeveloperScans,
    slaCriticalDays,
    slaHighDays,
  ]);

  function handleSelectBranch(nextBranch: string) {
    const nextParams = new URLSearchParams(searchParams);
    if (!nextBranch || nextBranch === "all") {
      nextParams.delete("branch");
    } else {
      nextParams.set("branch", nextBranch);
      setScanRef(nextBranch);
    }
    setSearchParams(nextParams, { replace: true });
  }

  async function startScan() {
    if (!projectId) return;
    setConfirmOpen(false);
    setBusy(true);
    setError(null);
    try {
      if (!activeEnginesList.length) {
        setError("Select at least one security module.");
        setBusy(false);
        return;
      }
      const isOwnerLocal = (project?.my_role || "owner").toLowerCase() === "owner";
      const body: Record<string, unknown> = {
        scan_mode: scanMode,
        scan_scope: scanScope,
        security_level: securityLevel,
        notify_email: notifyEmail,
        notify_in_app: notifyInApp,
        engines: activeEnginesList,
        path_excludes: pathExcludes
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean)
          .slice(0, 40),
        fail_severity: failSeverity,
      };
      if (!project?.github_repo_full_name && isOwnerLocal && target.trim()) body.target = target.trim();
      if (scanBranchStrategy === "multi" && multiBranchSelection.length > 0) {
        body.refs = multiBranchSelection;
      } else if (scanRef.trim()) {
        body.ref = scanRef.trim();
      }
      const res = await api<{ scan: Scan; scans?: Scan[] }>(`/workspace/projects/${projectId}/scans`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setTarget("");
      push("Security scan initiated", "success");
      await load();
      if (res.scans && res.scans.length > 1) {
        setActiveTab("scans");
      } else {
        navigate(`/user/projects/${projectId}/scans/${res.scan.id}`);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function cancelScan(scanId: string) {
    try {
      await api(`/workspace/scans/${scanId}/cancel`, { method: "POST" });
      push("Scan cancellation requested", "info");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function saveOptions() {
    if (!projectId || !project) return;
    const isOwnerLocal = (project.my_role || "owner").toLowerCase() === "owner";
    setOptionsBusy(true);
    setError(null);
    setOptionsSaved(false);
    try {
      if (!activeEnginesList.length) {
        setError("Select at least one security module before saving.");
        setShowDeepAdvanced(true);
        setOptionsBusy(false);
        return;
      }
      const patch: Record<string, unknown> = {
        security_level: securityLevel,
        notify_email_default: notifyEmail,
        notify_in_app_default: notifyInApp,
        scan_options: {
          engines: activeEnginesList,
          path_excludes: pathExcludes
            .split(/[\n,]+/)
            .map((s) => s.trim())
            .filter(Boolean)
            .slice(0, 40),
          fail_severity: failSeverity,
          scan_mode: scanMode,
          scan_scope: scanScope,
        },
      };
      if (isOwnerLocal) {
        patch.base_url = baseUrl.trim() || null;
        patch.require_suppression_approval = requireSuppressionApproval;
        patch.allow_developer_scans = allowDeveloperScans;
        patch.sla_critical_days = slaCriticalDays;
        patch.sla_high_days = slaHighDays;
      }
      if (project.github_repo_full_name) {
        patch.auto_scan_on_push = autoScan;
        const primary = autoBranch.trim() || project.github_default_branch || "main";
        patch.auto_scan_branch = primary;
        patch.monitored_branches = Array.from(
          new Set(monitoredBranches.length ? monitoredBranches : [primary]),
        );
      }
      const res = await api<{ project: Project }>(`/workspace/projects/${projectId}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      setProject(res.project);
      hydrateOptionsFromProject(res.project);
      setSaveConfirmOpen(false);
      setOptionsSaved(true);
      push("Project policy & options saved", "success");
      window.setTimeout(() => setOptionsSaved(false), 2600);
    } catch (err) {
      setError((err as Error).message);
      setSaveConfirmOpen(false);
    } finally {
      setOptionsBusy(false);
    }
  }

  async function runCompare(aId: string, bId: string) {
    if (!projectId || !aId || !bId || aId === bId) return;
    setCompareLoading(true);
    setCompareError(null);
    try {
      const res = await api<CompareResult>(
        `/workspace/projects/${projectId}/scans/compare?a=${encodeURIComponent(aId)}&b=${encodeURIComponent(bId)}`,
      );
      setCompareResult(res);
    } catch (err) {
      setCompareError((err as Error).message || "Could not compare selected scans.");
    } finally {
      setCompareLoading(false);
    }
  }

  const branchScopedScans = useMemo(() => {
    if (!selectedBranch || selectedBranch === "all") return scans;
    const fallbackDef = project?.github_default_branch || "main";
    return scans.filter((s) => (s.ref || fallbackDef) === selectedBranch);
  }, [scans, selectedBranch, project?.github_default_branch]);

  const filteredScans = useMemo(() => {
    const q = scanSearch.trim().toLowerCase();
    if (!q) return branchScopedScans;
    return branchScopedScans.filter((s) => {
      const headline = scanHeadline(s).toLowerCase();
      const sha = (s.commit_short || s.commit_sha || "").toLowerCase();
      const trig = scanTriggerLabel(s).toLowerCase();
      const refStr = (s.ref || "").toLowerCase();
      return (
        headline.includes(q) ||
        sha.includes(q) ||
        trig.includes(q) ||
        refStr.includes(q) ||
        s.status.toLowerCase().includes(q)
      );
    });
  }, [branchScopedScans, scanSearch]);

  const comparableScans = useMemo(
    () => scans.filter((s) => s.status === "completed" || s.status === "failed"),
    [scans],
  );

  if (error && !project) {
    return (
      <main className="flex w-full flex-1 flex-col gap-4 px-4 py-5 sm:px-6 lg:px-7">
        <AlertBanner tone="error">{error}</AlertBanner>
        <ButtonLink to="/user/projects" variant="secondary" leadingIcon={RiArrowLeftLine}>
          Back to projects
        </ButtonLink>
      </main>
    );
  }

  if (!project) {
    return <PageLoader label="Loading workspace scans…" />;
  }

  const myRole = (project.my_role || "owner").toLowerCase();
  const isOwner = myRole === "owner";
  const canEditProject = isOwner || myRole === "security_lead";
  const canManageTeam = isOwner || myRole === "security_lead";
  const canApproveSuppressions = isOwner || myRole === "security_lead";
  const canTriggerScan =
    project.can_trigger_scan ??
    (isOwner || myRole === "security_lead" || (myRole === "developer" && Boolean(project.allow_developer_scans)));
  const ownerGhNeedsReauth = Boolean(project.owner_github_needs_reauth) || (isOwner && ghNeedsReauth);
  const ownerGhDisconnected = Boolean(project.github_repo_id) && project.owner_github_connected === false;
  const scanBlockedReason =
    project.scan_block_reason ||
    (!canTriggerScan ? "Only project owners and security leads can start scans." : null);

  const defaultBranch = project.github_default_branch || "main";
  const autoBranchLabel =
    (monitoredBranches.length > 1
      ? monitoredBranches.join(", ")
      : project.auto_scan_branch || defaultBranch) || "default branch";
  const branchOptions = gitRefs.filter((r) => r.type === "branch" || !r.type);
  const availableBranchNames = Array.from(
    new Set([
      defaultBranch,
      ...monitoredBranches,
      ...(branchInfo?.branches || []).map((b) => b.name),
      ...branchOptions.map((r) => r.name),
    ].filter(Boolean)),
  );
  const pendingApprovals = suppressions.filter((s) => s.status === "pending_approval").length;

  const latestScan = branchScopedScans[0] || null;
  const latestFinished = branchScopedScans.find((s) => s.status === "completed" || s.status === "failed") || null;
  const latestFindingsCount = latestFinished?.summary?.findings_count ?? 0;
  const latestSev = latestFinished?.summary?.by_severity || {};
  const latestCritHigh = Number(latestSev.critical || 0) + Number(latestSev.high || 0);
  const latestSha = latestScan ? shortCommit(latestScan.commit_short, latestScan.commit_sha) : null;

  const statItems: KpiItem[] = [
    {
      label: selectedBranch === "all" ? "Total scans" : `Scans (${selectedBranch})`,
      value: branchScopedScans.length,
      icon: RiRadarLine,
      delta: !latestScan ? "Ready" : formatStatus(latestScan.status),
      deltaTone:
        latestScan?.status === "failed"
          ? "critical"
          : latestScan?.status === "running" || latestScan?.status === "queued"
            ? "medium"
            : "neutral",
      subtitle: latestSha || scanRef || defaultBranch,
    },
    {
      label: "Latest findings",
      value: latestFinished ? latestFindingsCount : 0,
      icon: RiBugLine,
      delta: !latestFinished
        ? "No scan yet"
        : latestFindingsCount === 0
          ? "Clean pass"
          : latestCritHigh > 0
            ? `${latestCritHigh} high+`
            : `${latestFindingsCount} low/med`,
      deltaTone: !latestFinished
        ? "neutral"
        : latestFindingsCount === 0
          ? "success"
          : latestCritHigh > 0
            ? "critical"
            : "medium",
      subtitle: latestFinished ? relativeTime(latestFinished.finished_at || latestFinished.created_at) || undefined : undefined,
    },
    {
      label: "Scan profile",
      value: formatDepth(securityLevel),
      icon: RiShieldCheckLine,
      delta: formatMode(scanMode),
      deltaColor: undefined,
      deltaTone: scanMode === "rules_plus_ai" ? "ai" : "neutral",
      subtitle: `${activeEnginesList.length}/${ALL_ENGINE_CATALOG.length} modules`,
    } as KpiItem,
    {
      label: "Push monitoring",
      value: project.github_repo_full_name ? (autoScan ? "Auto-scan" : "Manual") : "Manual",
      icon: RiGitBranchLine,
      delta: autoScan ? autoBranch || defaultBranch : scanRef.trim() || defaultBranch,
      deltaTone: autoScan ? "success" : "neutral",
      subtitle: formatScope(scanScope),
    },
  ];

  return (
    <main className="flex w-full flex-1 flex-col gap-5 px-4 py-5 sm:px-6 lg:px-7">
      <PageHeader
        breadcrumbs={[
          { label: "Projects", to: "/user/projects" },
          { label: project.name },
        ]}
        title={
          <div className="flex flex-wrap items-center gap-2.5">
            <ProjectSwitcher current={project} variant="heading" />
            <span className="font-normal text-[var(--text-muted)] select-none" aria-hidden="true">
              /
            </span>
            <BranchSwitcher
              selectedBranch={selectedBranch}
              branches={branchInfo?.branches || []}
              defaultBranch={defaultBranch}
              totalScans={scans.length}
              loading={branchesLoading}
              onSelectBranch={handleSelectBranch}
            />
            {myRole !== "owner" ? (
              <Badge tone={myRole === "auditor" ? "neutral" : "ai"} className="capitalize">
                {myRole === "auditor" ? "Auditor (Read-only)" : myRole.replace(/_/g, " ")}
              </Badge>
            ) : null}
          </div>
        }
        subtitle={
          <span className="flex flex-wrap items-center gap-1.5">
            <span>{project.description || "Run security scans and inspect findings for this repository."}</span>
            {project.github_repo_full_name ? (
              <>
                <span>·</span>
                {project.github_html_url ? (
                  <a
                    href={project.github_html_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-[var(--text-accent)] no-underline hover:underline"
                  >
                    <RiGithubFill className="size-3.5" aria-hidden="true" />
                    {project.github_repo_full_name}
                    <RiExternalLinkLine className="size-3" aria-hidden="true" />
                  </a>
                ) : (
                  <span className="font-mono">{project.github_repo_full_name}</span>
                )}
              </>
            ) : null}
            {project.auto_scan_on_push ? (
              <>
                <span>·</span>
                <span>Auto-scan on</span>
                <code className="rounded-[4px] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] text-[var(--text-primary)]">
                  {autoBranchLabel}
                </code>
              </>
            ) : null}
          </span>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {optionsSaved ? <SuccessBadge>Options saved</SuccessBadge> : null}
            {pendingChanges.length > 0 && !showOptions ? (
              <Badge tone="medium">{pendingChanges.length} unsaved</Badge>
            ) : null}
            {comparableScans.length >= 2 ? (
              <Button
                type="button"
                variant="secondary"
                leadingIcon={RiGitMergeLine}
                onClick={() => {
                  const first = comparableScans[1]?.id || comparableScans[0]?.id || "";
                  const second = comparableScans[0]?.id || "";
                  setCompareA(first);
                  setCompareB(second);
                  setCompareOpen(true);
                  if (first && second && first !== second) {
                    void runCompare(first, second);
                  }
                }}
              >
                Compare scans
              </Button>
            ) : null}
            {canEditProject ? (
              <Button
                type="button"
                variant="secondary"
                leadingIcon={RiEqualizerLine}
                aria-expanded={showOptions}
                onClick={() => setShowOptions((v) => !v)}
              >
                {showOptions ? "Hide options" : "Edit options"}
              </Button>
            ) : null}
            {canTriggerScan ? (
              <Button
                type="button"
                variant="primary"
                leadingIcon={RiPlayFill}
                loading={busy}
                onClick={() => {
                  const activeBr =
                    selectedBranch !== "all"
                      ? selectedBranch
                      : scanRef.trim() || defaultBranch;
                  setScanBranchStrategy("single");
                  setMultiBranchSelection((prev) => (prev.length ? prev : [activeBr]));
                  setConfirmOpen(true);
                }}
              >
                Scan now
              </Button>
            ) : null}
          </div>
        }
      />

      {ownerGhNeedsReauth || ownerGhDisconnected ? (
        <AlertBanner
          tone="warning"
          title="GitHub repository connection interrupted"
          action={
            isOwner ? (
              <a
                href="/workspace/github/authorize"
                className="ss-btn ss-btn--primary ss-btn--xs inline-flex items-center gap-1.5 no-underline"
              >
                <RiGithubFill className="size-3.5" aria-hidden="true" />
                Reconnect GitHub
              </a>
            ) : undefined
          }
        >
          {ownerGhDisconnected
            ? "The linked GitHub token was disconnected; private cloning and push webhooks require reconnection."
            : "GitHub token expired or revoked; re-authenticate to resume automatic push scans."}
        </AlertBanner>
      ) : null}

      {scanBlockedReason ? (
        <AlertBanner tone="info">{scanBlockedReason}</AlertBanner>
      ) : null}

      {project.github_repo_full_name ? (
        <GitHubBotInstallPrompt
          projectId={project.id}
          repoFullName={project.github_repo_full_name}
          variant="banner"
        />
      ) : null}

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <KpiGrid items={statItems} />

      {/* Scan & Project Options Drawer */}
      {showOptions ? (
        <Panel calibrated className="p-0 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-4 py-3">
            <div>
              <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                Scan &amp; project options
              </h2>
              <p className="m-0 text-[12px] text-[var(--text-muted)]">
                Configure scan depth, 16 security coverage engines, DAST URL, and SLA governance.
              </p>
            </div>
            <div className="flex items-center gap-2">
              {pendingChanges.length > 0 ? (
                <Badge tone="low">{pendingChanges.length} modified</Badge>
              ) : null}
              <Button
                type="button"
                variant="secondary"
                size="xs"
                iconOnly
                leadingIcon={RiCloseLine}
                aria-label="Close options"
                onClick={() => setShowOptions(false)}
              />
            </div>
          </div>

          <div className="divide-y divide-[var(--border-subtle)]">
            {/* Primary 4 Controls Grid */}
            <div className="grid grid-cols-1 gap-5 p-4 lg:grid-cols-2 lg:gap-x-8">
              <div>
                <div className="mb-2 flex items-baseline justify-between">
                  <span className="text-[13px] font-semibold text-[var(--text-primary)]">Scan depth</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Rule pack depth</span>
                </div>
                <div className="grid grid-cols-3 gap-1.5 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-1" role="radiogroup" aria-label="Scan depth">
                  {(
                    [
                      { id: "basic", label: "Basic", hint: "Fast pass" },
                      { id: "standard", label: "Standard", hint: "Balanced" },
                      { id: "strict", label: "Strict", hint: "Deepest" },
                    ] as const
                  ).map((opt) => {
                    const active = securityLevel === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        onClick={() => setSecurityLevel(opt.id)}
                        className={cx(
                          "flex cursor-pointer flex-col items-start gap-0.5 rounded-[6px] border px-2.5 py-2 text-left transition-colors outline-none",
                          active
                            ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                            : "border-transparent bg-transparent text-[var(--text-secondary)] hover:bg-[var(--bg-surface)] hover:text-[var(--text-primary)]",
                        )}
                      >
                        <span className="text-[12.5px] font-semibold">{opt.label}</span>
                        <span className={cx("text-[11px]", active ? "opacity-80" : "text-[var(--text-muted)]")}>
                          {opt.hint}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div>
                <div className="mb-2 flex items-baseline justify-between">
                  <span className="text-[13px] font-semibold text-[var(--text-primary)]">Scan scope</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Files analyzed</span>
                </div>
                <div className="grid grid-cols-2 gap-1.5 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-1" role="radiogroup" aria-label="Scan scope">
                  {(
                    [
                      { id: "full", label: "Full repository", hint: "Entire codebase" },
                      { id: "changed", label: "Changed files only", hint: "Diff-scoped" },
                    ] as const
                  ).map((opt) => {
                    const active = scanScope === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        onClick={() => setScanScope(opt.id)}
                        className={cx(
                          "flex cursor-pointer flex-col items-start gap-0.5 rounded-[6px] border px-2.5 py-2 text-left transition-colors outline-none",
                          active
                            ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                            : "border-transparent bg-transparent text-[var(--text-secondary)] hover:bg-[var(--bg-surface)] hover:text-[var(--text-primary)]",
                        )}
                      >
                        <span className="text-[12.5px] font-semibold">{opt.label}</span>
                        <span className={cx("text-[11px]", active ? "opacity-80" : "text-[var(--text-muted)]")}>
                          {opt.hint}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <SelectField
                label="Branch or tag (next scan)"
                value={scanRef || defaultBranch}
                disabled={refsLoading}
                onChange={(e) => setScanRef(e.target.value)}
              >
                <option value={defaultBranch}>{defaultBranch} (default)</option>
                {gitRefs
                  .filter((r) => r.name !== defaultBranch)
                  .map((r) => (
                    <option key={`${r.type}:${r.name}`} value={r.name}>
                      {r.name} ({r.type})
                    </option>
                  ))}
              </SelectField>

              <div className="flex flex-col gap-1.5">
                <span className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
                  <RiNotification3Line className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
                  Notify when finished
                </span>
                <div className="grid grid-cols-2 gap-2">
                  {[
                    { key: "inapp", label: "In-app alerts", checked: notifyInApp, toggle: () => setNotifyInApp((v) => !v) },
                    { key: "email", label: "Email summary", checked: notifyEmail, toggle: () => setNotifyEmail((v) => !v) },
                  ].map((ch) => (
                    <button
                      key={ch.key}
                      type="button"
                      role="switch"
                      aria-checked={ch.checked}
                      onClick={ch.toggle}
                      className={cx(
                        "flex h-9 cursor-pointer items-center justify-between rounded-[6px] border px-3 text-[13px] font-medium transition-colors",
                        ch.checked
                          ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                          : "border-[var(--border-control)] bg-[var(--bg-canvas)] text-[var(--text-muted)]",
                      )}
                    >
                      <span>{ch.label}</span>
                      <span
                        className={cx(
                          "flex size-4 items-center justify-center rounded-[4px] border",
                          ch.checked
                            ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                            : "border-[var(--border-control)] bg-[var(--bg-surface)] text-transparent",
                        )}
                      >
                        <RiCheckLine className="size-3" aria-hidden="true" />
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Auto-scan on Push */}
            {project.github_repo_full_name ? (
              <div className="flex flex-col gap-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                      Auto-scan on GitHub push
                    </span>
                    <p className="m-0 text-[12px] text-[var(--text-muted)]">
                      Automatically trigger scans when commits land on monitored branches.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant={autoScan ? "primary" : "secondary"}
                      disabled={ghNeedsReauth}
                      onClick={() => setAutoScan((v) => !v)}
                    >
                      {autoScan ? "Auto-scan Enabled" : "Enable Auto-scan"}
                    </Button>
                    <SelectField
                      aria-label="Primary watched branch"
                      value={autoBranch || defaultBranch}
                      disabled={!autoScan || ghNeedsReauth || refsLoading}
                      onChange={(e) => {
                        const val = e.target.value;
                        setAutoBranch(val);
                        if (val && !monitoredBranches.includes(val)) {
                          setMonitoredBranches((prev) => Array.from(new Set([val, ...prev])));
                        }
                      }}
                    >
                      <option value={defaultBranch}>{defaultBranch} (default)</option>
                      {branchOptions
                        .filter((r) => r.name !== defaultBranch)
                        .map((r) => (
                          <option key={`auto:${r.name}`} value={r.name}>
                            {r.name}
                          </option>
                        ))}
                    </SelectField>
                  </div>
                </div>
                {autoScan ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[12px] font-semibold text-[var(--text-muted)]">
                      Watched branches:
                    </span>
                    {availableBranchNames.map((bName) => {
                      const checked = monitoredBranches.includes(bName);
                      return (
                        <button
                          key={`watch:${bName}`}
                          type="button"
                          onClick={() =>
                            setMonitoredBranches((prev) =>
                              prev.includes(bName)
                                ? prev.length > 1
                                  ? prev.filter((x) => x !== bName)
                                  : prev
                                : [...prev, bName],
                            )
                          }
                          className={cx(
                            "inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-[5px] border px-2.5 font-mono text-[11.5px] font-medium transition-colors",
                            checked
                              ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                              : "border-[var(--border-control)] bg-[var(--bg-canvas)] text-[var(--text-secondary)]",
                          )}
                        >
                          {checked ? <RiCheckLine className="size-3" aria-hidden="true" /> : null}
                          <span>{bName}</span>
                        </button>
                      );
                    })}
                  </div>
                ) : null}
              </div>
            ) : null}

            {/* Advanced 16 Engines + Policy + Governance + SLA */}
            <div>
              <button
                type="button"
                aria-expanded={showDeepAdvanced}
                onClick={() => setShowDeepAdvanced((v) => !v)}
                className="flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 bg-transparent px-4 py-3 text-left transition-colors hover:bg-[var(--bg-subtle)]/60"
              >
                <div>
                  <span className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                    Advanced engines, DAST &amp; governance SLA
                  </span>
                  <span className="block text-[12px] text-[var(--text-muted)]">
                    {formatMode(scanMode)} · {activeEnginesList.length}/{ALL_ENGINE_CATALOG.length} engines active · Severity gate: {failSeverity}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone="ai">{formatMode(scanMode)}</Badge>
                  <Badge tone="neutral">
                    {activeEnginesList.length}/{ALL_ENGINE_CATALOG.length} modules
                  </Badge>
                  <RiArrowDownSLine
                    className={cx(
                      "size-4 text-[var(--text-muted)] transition-transform duration-150",
                      showDeepAdvanced && "rotate-180",
                    )}
                    aria-hidden="true"
                  />
                </div>
              </button>

              {showDeepAdvanced ? (
                <div className="flex flex-col gap-5 border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)]/35 p-4">
                  {/* Scan Mode */}
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Scan mode">
                    {[
                      { id: "rules_plus_ai" as const, label: "Rules + AI Triage", hint: "Full analyzers + AI summary & remediation diffs" },
                      { id: "rules_only" as const, label: "Deterministic Rules Only", hint: "Zero LLM latency; static/SCA/secret analyzers only" },
                    ].map((m) => {
                      const active = scanMode === m.id;
                      return (
                        <button
                          key={m.id}
                          type="button"
                          role="radio"
                          aria-checked={active}
                          onClick={() => setScanMode(m.id)}
                          className={cx(
                            "flex cursor-pointer flex-col items-start gap-0.5 rounded-[6px] border px-3 py-2 text-left transition-colors",
                            active
                              ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                              : "border-[var(--border-control)] bg-[var(--bg-surface)] text-[var(--text-secondary)]",
                          )}
                        >
                          <span className="text-[13px] font-semibold">{m.label}</span>
                          <span className={cx("text-[11.5px]", active ? "opacity-80" : "text-[var(--text-muted)]")}>
                            {m.hint}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  {/* 16 Engines Toggle Matrix */}
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                        Security coverage engines ({activeEnginesList.length}/{ALL_ENGINE_CATALOG.length})
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Button
                          type="button"
                          variant="secondary"
                          size="xs"
                          onClick={() => setEngines(buildEnginesMap())}
                        >
                          Select all
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          onClick={() => setEngines(buildEnginesMap(CORE_ENGINE_KEYS))}
                        >
                          Core only (3)
                        </Button>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-4">
                      {ALL_ENGINE_CATALOG.map((item) => {
                        const checked = engines[item.key];
                        return (
                          <button
                            key={item.key}
                            type="button"
                            role="checkbox"
                            aria-checked={checked}
                            onClick={() => setEngines((v) => ({ ...v, [item.key]: !v[item.key] }))}
                            className={cx(
                              "flex cursor-pointer items-center justify-between gap-2 rounded-[6px] border px-2.5 py-2 text-left transition-colors",
                              checked
                                ? "border-[var(--focus-ring)] bg-[var(--bg-surface)] text-[var(--text-primary)]"
                                : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)]",
                            )}
                          >
                            <span className="min-w-0 truncate">
                              <span className="block truncate text-[12.5px] font-semibold text-[var(--text-primary)]">
                                {item.label}
                              </span>
                              <span className="block truncate text-[11px] text-[var(--text-muted)]">
                                {item.category}
                              </span>
                            </span>
                            <span
                              className={cx(
                                "flex size-4 shrink-0 items-center justify-center rounded-[4px] border",
                                checked
                                  ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                                  : "border-[var(--border-control)] bg-[var(--bg-subtle)] text-transparent",
                              )}
                            >
                              <RiCheckLine className="size-3" aria-hidden="true" />
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Policy, Targets & Excludes */}
                  <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
                    <SelectField
                      label="Severity gate policy"
                      value={failSeverity}
                      onChange={(e) => setFailSeverity(e.target.value as typeof failSeverity)}
                    >
                      <option value="off">Off (always report)</option>
                      <option value="critical">Fail if ≥ critical</option>
                      <option value="high">Fail if ≥ high</option>
                      <option value="medium">Fail if ≥ medium</option>
                    </SelectField>

                    <TextField
                      label={`Target override ${project.github_repo_full_name ? "(locked to repo)" : "(next scan)"}`}
                      value={project.github_repo_full_name ? project.github_repo_full_name : target}
                      onChange={(e) => setTarget(e.target.value)}
                      disabled={Boolean(project.github_repo_full_name) || !isOwner}
                      placeholder={project.github_repo_full_name || "Optional repository URL or path"}
                      maxLength={512}
                    />

                    <TextField
                      label={`Live Web Application URL (DAST Target)${!isOwner ? " · Owner only" : ""}`}
                      type="url"
                      mono
                      placeholder="https://staging.example.com"
                      value={baseUrl}
                      disabled={!isOwner}
                      onChange={(e) => setBaseUrl(e.target.value)}
                    />

                    <TextArea
                      label="Path excludes (one pattern per line)"
                      rows={2}
                      value={pathExcludes}
                      onChange={(e) => setPathExcludes(e.target.value)}
                      placeholder={"node_modules/**\nvendor/**"}
                      className="min-h-[68px] font-mono text-[12px]"
                    />
                  </div>

                  {/* Governance & SLA */}
                  <div className="flex flex-col gap-3 border-t border-[var(--border-subtle)] pt-3.5">
                    <div className="flex items-center gap-2">
                      <RiShieldCheckLine className="size-4 text-[var(--text-accent)]" aria-hidden="true" />
                      <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                        Governance &amp; SLA Policy
                      </span>
                      {!isOwner ? <Badge tone="neutral">Owner only</Badge> : null}
                    </div>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 lg:items-end">
                      <label className={cx("flex items-center gap-2 text-[13px] text-[var(--text-primary)]", isOwner ? "cursor-pointer" : "cursor-not-allowed opacity-60")}>
                        <input
                          type="checkbox"
                          checked={requireSuppressionApproval}
                          disabled={!isOwner}
                          onChange={(e) => setRequireSuppressionApproval(e.target.checked)}
                        />
                        <span>Require two-person suppression approval</span>
                      </label>
                      <label className={cx("flex items-center gap-2 text-[13px] text-[var(--text-primary)]", isOwner ? "cursor-pointer" : "cursor-not-allowed opacity-60")}>
                        <input
                          type="checkbox"
                          checked={allowDeveloperScans}
                          disabled={!isOwner}
                          onChange={(e) => setAllowDeveloperScans(e.target.checked)}
                        />
                        <span>Allow developers to trigger scans</span>
                      </label>
                      <TextField
                        label="Critical SLA (days)"
                        type="number"
                        min={1}
                        max={90}
                        disabled={!isOwner}
                        value={slaCriticalDays}
                        onChange={(e) => setSlaCriticalDays(Number(e.target.value))}
                      />
                      <TextField
                        label="High SLA (days)"
                        type="number"
                        min={1}
                        max={180}
                        disabled={!isOwner}
                        value={slaHighDays}
                        onChange={(e) => setSlaHighDays(Number(e.target.value))}
                      />
                    </div>
                  </div>

                  {/* Danger Zone */}
                  {isOwner ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-3.5">
                      <div>
                        <span className="text-[13px] font-semibold text-[var(--sev-crit-ink)]">
                          Delete project
                        </span>
                        <span className="block text-[12px] text-[var(--text-muted)]">
                          Permanently remove this workspace and its complete scan history.
                        </span>
                      </div>
                      <ConfirmButton
                        variant="danger"
                        size="sm"
                        confirmLabel={`Confirm delete "${project.name}"`}
                        onConfirm={async () => {
                          try {
                            await api(`/workspace/projects/${project.id}`, { method: "DELETE" });
                            push(`Deleted project "${project.name}"`, "info");
                            navigate("/user/projects");
                          } catch (err) {
                            setError((err as Error).message);
                          }
                        }}
                      >
                        <RiDeleteBinLine className="size-3.5" aria-hidden="true" />
                        Delete project
                      </ConfirmButton>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 px-4 py-3">
            <span className="text-[12.5px] text-[var(--text-secondary)]">
              {pendingChanges.length > 0
                ? `${pendingChanges.length} setting${pendingChanges.length === 1 ? "" : "s"} modified — review before saving.`
                : "All options match your saved project configuration."}
            </span>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => {
                  hydrateOptionsFromProject(project);
                  setOptionsSaved(false);
                  setShowOptions(false);
                }}
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="primary"
                size="sm"
                loading={optionsBusy}
                onClick={() => {
                  setError(null);
                  if (!activeEnginesList.length) {
                    setError("Select at least one security module before saving.");
                    setShowDeepAdvanced(true);
                    return;
                  }
                  setSaveConfirmOpen(true);
                }}
              >
                Save changes
              </Button>
            </div>
          </div>
        </Panel>
      ) : null}

      {/* Scans vs Team & Governance Panel */}
      <DataTableCard
        kicker="Workspace"
        title={
          <Tabs
            size="sm"
            ariaLabel="Project sections"
            value={activeTab}
            onChange={setActiveTab}
            items={[
              {
                id: "scans",
                label: "Scan history",
                count: scans.length,
                icon: <RiRadarLine className="size-3.5" aria-hidden="true" />,
              },
              {
                id: "governance",
                label: "Team & Governance",
                count: members.length,
                icon: <RiTeamLine className="size-3.5" aria-hidden="true" />,
              },
            ]}
          />
        }
        controls={
          <div className="flex flex-wrap items-center gap-2">
            {pendingApprovals > 0 ? (
              <Badge tone="high">{pendingApprovals} suppression pending</Badge>
            ) : null}
            {failSeverity !== "off" ? (
              <Badge tone="medium">Gate ≥ {failSeverity}</Badge>
            ) : null}
            {activeTab === "scans" && scans.length > 0 ? (
              <SearchField
                value={scanSearch}
                onChange={setScanSearch}
                placeholder="Search commits or status…"
                className="w-56"
              />
            ) : null}
          </div>
        }
      >
        {activeTab === "scans" ? (
          !filteredScans.length ? (
            <div className="p-4">
              <EmptyState
                icon={RiRadarLine}
                title={scans.length ? "No scans match your search" : "No scans yet"}
                description={
                  scans.length
                    ? "Try clearing the search query to see every recorded run."
                    : "Start a manual scan above or enable auto-scan on push to monitor every commit."
                }
              />
            </div>
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>Scan / Commit</th>
                  <th>Status</th>
                  <th className="hidden md:table-cell">Trigger</th>
                  <th>Findings</th>
                  <th className="hidden sm:table-cell">Duration</th>
                  <th className="text-right">Report</th>
                </tr>
              </thead>
              <tbody>
                {filteredScans.map((scan) => {
                  const sha = shortCommit(scan.commit_short, scan.commit_sha);
                  const scanning = scan.status === "queued" || scan.status === "running";
                  const href = `/user/projects/${projectId}/scans/${scan.id}`;
                  const when = relativeTime(scan.finished_at || scan.created_at);
                  const findingsLabel = findingsCountLabel(scan);
                  const headline = scanHeadline(scan);
                  const percent = Math.max(
                    2,
                    Math.min(100, Number(scan.progress?.percent ?? (scan.status === "running" ? 15 : 4))),
                  );
                  const entering = enteringScanIds.includes(scan.id);

                  return (
                    <tr
                      key={scan.id}
                      onClick={() => navigate(href)}
                      className={cx(
                        "cursor-pointer transition-colors hover:bg-[var(--bg-subtle)]/65",
                        entering && "v-enter",
                      )}
                    >
                      <td>
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span className="flex size-7 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                            {scanning ? (
                              <Spinner size="xs" />
                            ) : (
                              <RiRadarLine className="size-3.5" aria-hidden="true" />
                            )}
                          </span>
                          <div className="min-w-0">
                            <span className="block max-w-[440px] truncate text-[13.5px] font-semibold text-[var(--text-primary)]">
                              {headline}
                            </span>
                            <span
                              className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11.5px] text-[var(--text-muted)]"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <span className="inline-flex items-center gap-1 font-mono text-[11.5px] text-[var(--text-secondary)]">
                                <RiGitBranchLine className="size-3 text-[var(--text-muted)]" aria-hidden="true" />
                                {scan.ref || defaultBranch}
                              </span>
                              {sha ? (
                                <span className="inline-flex items-center gap-1 font-mono text-[var(--text-accent)]">
                                  <RiGitCommitLine className="size-3" aria-hidden="true" />
                                  {sha}
                                  <CopyButton value={scan.commit_sha || sha} label="Copy" />
                                </span>
                              ) : (
                                <span>—</span>
                              )}
                              {when ? <span>· {when}</span> : null}
                              {scanning ? (
                                <span className="font-semibold text-[var(--text-accent)]">· {percent}%</span>
                              ) : null}
                            </span>
                          </div>
                        </div>
                      </td>
                      <td>
                        <StatusDot
                          tone={scanStatusTone(scan.status)}
                          pulse={scanning}
                          label={scan.status.toLowerCase()}
                        />
                      </td>
                      <td className="hidden md:table-cell text-[12.5px] text-[var(--text-secondary)]">
                        {scanTriggerLabel(scan)}
                      </td>
                      <td>
                        {scanning ? (
                          <StatusDot tone="blue" pulse label="Running" />
                        ) : findingsLabel === "—" || findingsLabel === "…" ? (
                          <span className="text-[var(--text-muted)]">{findingsLabel}</span>
                        ) : findingsLabel === "0" ? (
                          <span className="font-mono text-[12.5px] font-medium text-[var(--status-ok-ink)] tabular-nums">
                            0 findings
                          </span>
                        ) : (
                          <span className="font-mono text-[12.5px] font-semibold text-[var(--sev-crit-ink)] tabular-nums">
                            {findingsLabel} findings
                          </span>
                        )}
                      </td>
                      <td className="hidden sm:table-cell text-[12.5px] text-[var(--text-secondary)] tabular-nums">
                        {formatScanDuration(scan)}
                      </td>
                      <td className="text-right" onClick={(e) => e.stopPropagation()}>
                        {scanning && canTriggerScan ? (
                          <ConfirmButton
                            size="xs"
                            variant="danger"
                            confirmLabel="Confirm stop"
                            onConfirm={() => void cancelScan(scan.id)}
                          >
                            Cancel
                          </ConfirmButton>
                        ) : (
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            trailingIcon={RiArrowRightSLine}
                            onClick={() => navigate(href)}
                          >
                            Report
                          </Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )
        ) : (
          <div className="grid grid-cols-1 divide-y divide-[var(--border-subtle)] lg:grid-cols-2 lg:divide-x lg:divide-y-0">
            {/* Project Collaborators */}
            <div className="flex flex-col gap-3 p-4">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="m-0 text-[14.5px] font-semibold text-[var(--text-primary)]">
                    Project Collaborators (RBAC)
                  </h3>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    Assign Security Leads, Developers, or Read-Only Auditors.
                  </p>
                </div>
                <Badge tone="neutral">{members.length}</Badge>
              </div>

              {inviteError ? <AlertBanner tone="error">{inviteError}</AlertBanner> : null}
              {inviteNotice ? <AlertBanner tone="success">{inviteNotice}</AlertBanner> : null}

              {canManageTeam ? (
                <div className="flex flex-wrap items-start gap-2">
                  <div className="relative min-w-[210px] flex-1">
                    <TextField
                      aria-label="Search user by @username or email"
                      value={inviteEmail}
                      onChange={(e) => {
                        setInviteEmail(e.target.value);
                        setSelectedInvitee(null);
                      }}
                      placeholder="Search @username, name, or email…"
                    />
                    {!selectedInvitee && (searchingUsers || userMatches.length > 0) && inviteEmail.trim() ? (
                      <div className="absolute top-[calc(100%+4px)] right-0 left-0 z-30 overflow-hidden rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] shadow-[var(--shadow-float)]">
                        {searchingUsers ? (
                          <p className="m-0 px-3 py-2 text-[12px] text-[var(--text-muted)]">
                            Finding matching accounts…
                          </p>
                        ) : (
                          <ul className="m-0 max-h-56 list-none divide-y divide-[var(--border-subtle)] overflow-y-auto p-0">
                            {userMatches.map((match) => (
                              <li key={match.id}>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSelectedInvitee(match);
                                    setInviteEmail(match.username ? `@${match.username}` : match.display_name);
                                    setUserMatches([]);
                                  }}
                                  className="flex w-full cursor-pointer items-center justify-between gap-2.5 bg-transparent px-3 py-2 text-left hover:bg-[var(--bg-subtle)]"
                                >
                                  <span className="flex min-w-0 items-center gap-2">
                                    <img
                                      src={avatarUrl(match.avatar)}
                                      alt=""
                                      className="size-7 shrink-0 rounded-full object-cover"
                                    />
                                    <span className="min-w-0">
                                      <span className="block truncate text-[12.5px] font-semibold text-[var(--text-primary)]">
                                        {match.display_name}{" "}
                                        {match.username ? (
                                          <span className="font-mono font-normal text-[var(--text-muted)]">
                                            @{match.username}
                                          </span>
                                        ) : null}
                                      </span>
                                      <span className="block truncate text-[11px] text-[var(--text-muted)]">
                                        {match.email_hint}
                                      </span>
                                    </span>
                                  </span>
                                  {match.existing_role ? (
                                    <Badge size="sm" tone="neutral" className="capitalize">
                                      {match.existing_role}
                                    </Badge>
                                  ) : (
                                    <Badge size="sm" tone="low">Select</Badge>
                                  )}
                                </button>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ) : null}
                  </div>

                  <SelectField
                    aria-label="Collaborator role"
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value as typeof inviteRole)}
                  >
                    {isOwner ? <option value="security_lead">Security Lead</option> : null}
                    <option value="developer">Developer</option>
                    <option value="auditor">Auditor (Read-Only)</option>
                  </SelectField>

                  <Button
                    type="button"
                    variant="primary"
                    leadingIcon={RiAddLine}
                    loading={inviteBusy}
                    disabled={!selectedInvitee && !inviteEmail.trim()}
                    onClick={async () => {
                      if (!projectId) return;
                      setInviteBusy(true);
                      setInviteError(null);
                      setInviteNotice(null);
                      try {
                        const raw = inviteEmail.trim();
                        const body: Record<string, unknown> = {
                          role: inviteRole,
                          require_acceptance: true,
                        };
                        if (selectedInvitee) {
                          body.user_id = selectedInvitee.id;
                        } else if (raw.startsWith("@")) {
                          body.username = raw.slice(1);
                        } else if (raw.includes("@")) {
                          body.email = raw;
                        } else {
                          body.username = raw;
                        }
                        const res = await api<{ member: ProjectMember }>(
                          `/workspace/projects/${projectId}/members`,
                          { method: "POST", body: JSON.stringify(body) },
                        );
                        setMembers((prev) => {
                          const exists = prev.some((m) => m.user_id === res.member.user_id);
                          return exists
                            ? prev.map((m) => (m.user_id === res.member.user_id ? res.member : m))
                            : [...prev, res.member];
                        });
                        setInviteEmail("");
                        setSelectedInvitee(null);
                        setInviteNotice(`Invitation dispatched to ${res.member.display_name || res.member.email}.`);
                        push("Collaborator invited", "success");
                      } catch (err) {
                        setInviteError((err as Error).message || "Could not send invite.");
                      } finally {
                        setInviteBusy(false);
                      }
                    }}
                  >
                    Invite
                  </Button>
                </div>
              ) : null}

              <ul className="m-0 list-none divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)] p-0">
                {members.map((m) => {
                  const invStatus = m.invite_status || "accepted";
                  const canEditRow = canManageTeam && m.role !== "owner" && (isOwner || m.role !== "security_lead");
                  const rowBusy = memberActionBusyId === m.user_id;
                  return (
                    <li key={m.user_id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <img
                          src={avatarUrl(m.avatar || "slate")}
                          alt=""
                          className="size-8 shrink-0 rounded-full border border-[var(--border-subtle)] object-cover"
                        />
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate text-[13px] font-semibold text-[var(--text-primary)]">
                              {m.display_name || m.email}
                            </span>
                            {m.username ? (
                              <span className="font-mono text-[11.5px] text-[var(--text-muted)]">
                                @{m.username}
                              </span>
                            ) : null}
                            <Badge size="sm" tone={m.role === "owner" ? "ai" : "neutral"} className="capitalize">
                              {m.role.replace(/_/g, " ")}
                            </Badge>
                            {invStatus !== "accepted" ? (
                              <Badge size="sm" tone={inviteStatusTone(invStatus)} className="capitalize">
                                {invStatus}
                              </Badge>
                            ) : null}
                          </div>
                          <span className="truncate text-[11.5px] text-[var(--text-muted)]">{m.email}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5">
                        {canEditRow ? (
                          <SelectField
                            aria-label={`Role for ${m.display_name || m.email}`}
                            value={m.role}
                            disabled={rowBusy}
                            className="h-7 text-[12px]"
                            onChange={async (e) => {
                              if (!projectId) return;
                              const nextRole = e.target.value;
                              setMemberActionBusyId(m.user_id);
                              setInviteError(null);
                              try {
                                const res = await api<{ member: ProjectMember }>(
                                  `/workspace/projects/${projectId}/members/${m.user_id}`,
                                  { method: "PATCH", body: JSON.stringify({ role: nextRole }) },
                                );
                                setMembers((prev) => prev.map((x) => (x.user_id === m.user_id ? res.member : x)));
                                push("Member role updated", "success");
                              } catch (err) {
                                setInviteError((err as Error).message || "Could not update role.");
                              } finally {
                                setMemberActionBusyId(null);
                              }
                            }}
                          >
                            {isOwner ? <option value="security_lead">Security Lead</option> : null}
                            <option value="developer">Developer</option>
                            <option value="auditor">Auditor</option>
                          </SelectField>
                        ) : null}

                        {canManageTeam && invStatus !== "accepted" ? (
                          <Button
                            type="button"
                            variant="secondary"
                            size="xs"
                            loading={rowBusy}
                            onClick={async () => {
                              if (!projectId) return;
                              setMemberActionBusyId(m.user_id);
                              setInviteError(null);
                              setInviteNotice(null);
                              try {
                                const res = await api<{ member: ProjectMember }>(
                                  `/workspace/projects/${projectId}/members/${m.user_id}`,
                                  { method: "PATCH", body: JSON.stringify({ role: m.role, resend_invite: true }) },
                                );
                                setMembers((prev) => prev.map((x) => (x.user_id === m.user_id ? res.member : x)));
                                setInviteNotice("Invitation re-sent.");
                              } catch (err) {
                                setInviteError((err as Error).message || "Could not resend invite.");
                              } finally {
                                setMemberActionBusyId(null);
                              }
                            }}
                          >
                            {invStatus === "declined" ? "Re-invite" : "Resend"}
                          </Button>
                        ) : null}

                        {isOwner && m.role !== "owner" ? (
                          <ConfirmButton
                            size="xs"
                            variant="ghost"
                            confirmLabel="Remove?"
                            disabled={rowBusy}
                            onConfirm={async () => {
                              if (!projectId) return;
                              setMemberActionBusyId(m.user_id);
                              setInviteError(null);
                              try {
                                await api(`/workspace/projects/${projectId}/members/${m.user_id}`, {
                                  method: "DELETE",
                                });
                                setMembers((prev) => prev.filter((x) => x.user_id !== m.user_id));
                                push("Member removed", "info");
                              } catch (err) {
                                setInviteError((err as Error).message || "Could not remove member.");
                              } finally {
                                setMemberActionBusyId(null);
                              }
                            }}
                          >
                            Remove
                          </ConfirmButton>
                        ) : null}
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>

            {/* Suppression Approval Queue */}
            <div className="flex flex-col gap-3 p-4">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="m-0 text-[14.5px] font-semibold text-[var(--text-primary)]">
                    Suppression Approval Queue
                  </h3>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    Two-person review for risk acceptance &amp; false-positive suppressions.
                  </p>
                </div>
                {pendingApprovals > 0 ? <Badge tone="high">{pendingApprovals} pending</Badge> : null}
              </div>

              {suppressionError ? <AlertBanner tone="error">{suppressionError}</AlertBanner> : null}

              {suppressions.length === 0 ? (
                <p className="m-0 py-6 text-center text-[13px] text-[var(--text-muted)]">
                  No suppressions or risk-acceptance requests yet.
                </p>
              ) : (
                <ul className="m-0 list-none divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)] p-0">
                  {suppressions.map((s) => (
                    <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <code className="font-mono text-[12px] font-semibold text-[var(--text-primary)]">
                            {s.fingerprint.slice(0, 12)}
                          </code>
                          <Badge
                            size="sm"
                            tone={
                              s.status === "pending_approval"
                                ? "high"
                                : s.status === "approved"
                                  ? "success"
                                  : "neutral"
                            }
                            className="capitalize"
                          >
                            {s.status.replace(/_/g, " ")}
                          </Badge>
                        </div>
                        <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-secondary)]">
                          {s.justification || s.reason || "No justification provided"}
                        </p>
                      </div>

                      {s.status === "pending_approval" && canApproveSuppressions ? (
                        <div className="flex items-center gap-1.5">
                          <Button
                            type="button"
                            variant="primary"
                            size="xs"
                            onClick={async () => {
                              setSuppressionError(null);
                              try {
                                const res = await api<{ suppression: FindingSuppressionItem }>(
                                  `/workspace/projects/${projectId}/suppressions/${s.id}/review`,
                                  { method: "POST", body: JSON.stringify({ decision: "approved", expires_in_days: 90 }) },
                                );
                                setSuppressions((prev) => prev.map((x) => (x.id === s.id ? res.suppression : x)));
                                push("Suppression approved for 90 days", "success");
                              } catch (err) {
                                setSuppressionError((err as Error).message || "Could not approve suppression.");
                              }
                            }}
                          >
                            Approve (90d)
                          </Button>
                          <ConfirmButton
                            size="xs"
                            variant="danger"
                            confirmLabel="Confirm reject"
                            onConfirm={async () => {
                              setSuppressionError(null);
                              try {
                                const res = await api<{ suppression: FindingSuppressionItem }>(
                                  `/workspace/projects/${projectId}/suppressions/${s.id}/review`,
                                  { method: "POST", body: JSON.stringify({ decision: "rejected" }) },
                                );
                                setSuppressions((prev) => prev.map((x) => (x.id === s.id ? res.suppression : x)));
                                push("Suppression rejected", "info");
                              } catch (err) {
                                setSuppressionError((err as Error).message || "Could not reject suppression.");
                              }
                            }}
                          >
                            Reject
                          </ConfirmButton>
                        </div>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </DataTableCard>

      {/* Save Options Diff Confirmation Modal */}
      <Modal
        open={saveConfirmOpen}
        onOpenChange={(next) => {
          if (!optionsBusy) setSaveConfirmOpen(next);
        }}
        title="Save project options?"
        subtitle={`Persist security policy defaults for ${project.name}.`}
        badge={<Badge tone="ai">Policy update</Badge>}
        footer={
          <>
            <Button
              type="button"
              variant="secondary"
              disabled={optionsBusy}
              onClick={() => setSaveConfirmOpen(false)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              loading={optionsBusy}
              onClick={() => void saveOptions()}
            >
              Confirm &amp; save
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          {pendingChanges.length === 0 ? (
            <p className="m-0 text-[13px] text-[var(--text-secondary)]">
              No setting changes detected — confirm to re-apply defaults and refresh push webhook registration.
            </p>
          ) : (
            <div className="divide-y divide-[var(--border-subtle)] rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/50">
              {pendingChanges.map((diff) => (
                <div
                  key={diff.label}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12.5px]"
                >
                  <span className="font-semibold text-[var(--text-primary)]">{diff.label}</span>
                  <span className="inline-flex flex-wrap items-center gap-1.5">
                    <span className="rounded-[4px] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[var(--text-muted)] line-through">
                      {diff.from}
                    </span>
                    <RiArrowRightLine className="size-3.5 text-[var(--text-accent)]" aria-hidden="true" />
                    <Badge size="sm" tone="low">{diff.to}</Badge>
                  </span>
                </div>
              ))}
            </div>
          )}
          <p className="m-0 text-[12px] text-[var(--text-muted)]">
            Active defaults: {formatDepth(securityLevel)} depth · {formatScope(scanScope)} · {formatMode(scanMode)} · {activeEnginesList.length}/{ALL_ENGINE_CATALOG.length} modules.
          </p>
        </div>
      </Modal>

      {/* Start Scan Modal (Single vs Multi-branch) */}
      <Modal
        open={confirmOpen}
        onOpenChange={(next) => {
          if (!busy) setConfirmOpen(next);
        }}
        title="Launch Security Scan"
        subtitle={`${formatMode(scanMode)} · ${scanScope === "changed" ? "Changed files only" : "Full tree"} · ${activeEnginesList.length} active engines`}
        footer={
          <>
            <Button type="button" variant="secondary" disabled={busy} onClick={() => setConfirmOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              leadingIcon={RiPlayFill}
              loading={busy}
              disabled={scanBranchStrategy === "multi" && multiBranchSelection.length === 0}
              onClick={() => void startScan()}
            >
              {scanBranchStrategy === "multi"
                ? `Scan ${multiBranchSelection.length} branch${multiBranchSelection.length === 1 ? "" : "es"}`
                : "Confirm scan"}
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-2 gap-1 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-1">
            {[
              { id: "single" as const, label: "Single branch" },
              { id: "multi" as const, label: "Multiple branches" },
            ].map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => setScanBranchStrategy(mode.id)}
                className={cx(
                  "h-8 cursor-pointer rounded-[6px] border text-[12.5px] font-semibold transition-colors",
                  scanBranchStrategy === mode.id
                    ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                    : "border-transparent bg-transparent text-[var(--text-secondary)]",
                )}
              >
                {mode.label}
              </button>
            ))}
          </div>

          {scanBranchStrategy === "single" ? (
            <SelectField
              label="Target branch or ref"
              value={scanRef || defaultBranch}
              onChange={(e) => setScanRef(e.target.value)}
            >
              {availableBranchNames.map((bName) => (
                <option key={`single:${bName}`} value={bName}>
                  {bName}{bName === defaultBranch ? " (default)" : ""}
                </option>
              ))}
            </SelectField>
          ) : (
            <div className="flex flex-col gap-2.5">
              <div className="flex flex-wrap gap-1.5">
                {Array.from(new Set([...availableBranchNames, ...multiBranchSelection])).map((bName) => {
                  const picked = multiBranchSelection.includes(bName);
                  return (
                    <button
                      key={`pick:${bName}`}
                      type="button"
                      onClick={() =>
                        setMultiBranchSelection((prev) =>
                          prev.includes(bName) ? prev.filter((x) => x !== bName) : [...prev, bName],
                        )
                      }
                      className={cx(
                        "inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-[5px] border px-2.5 font-mono text-[11.5px] transition-colors",
                        picked
                          ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                          : "border-[var(--border-control)] bg-[var(--bg-canvas)] text-[var(--text-secondary)]",
                      )}
                    >
                      {picked ? <RiCheckLine className="size-3" aria-hidden="true" /> : null}
                      <span>{bName}</span>
                    </button>
                  );
                })}
              </div>
              <div className="flex items-end gap-2">
                <TextField
                  className="flex-1"
                  mono
                  value={customMultiBranch}
                  onChange={(e) => setCustomMultiBranch(e.target.value)}
                  placeholder="Add custom branch (e.g. release/v2)"
                />
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    const cleaned = customMultiBranch.trim();
                    if (!cleaned) return;
                    setMultiBranchSelection((prev) => (prev.includes(cleaned) ? prev : [...prev, cleaned]));
                    setCustomMultiBranch("");
                  }}
                >
                  Add branch
                </Button>
              </div>
            </div>
          )}
        </div>
      </Modal>

      {/* Compare Two Scans Modal */}
      <Modal
        open={compareOpen}
        onOpenChange={setCompareOpen}
        title="Compare Two Scans"
        subtitle="Inspect newly introduced, remediated, and unchanged findings between runs."
        size="lg"
      >
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <SelectField
              label="Baseline scan (A)"
              value={compareA}
              onChange={(e) => {
                setCompareA(e.target.value);
                void runCompare(e.target.value, compareB);
              }}
            >
              {comparableScans.map((s) => (
                <option key={`cmp-a:${s.id}`} value={s.id}>
                  {scanHeadline(s)} · {shortCommit(s.commit_short, s.commit_sha) || s.ref || s.status}
                </option>
              ))}
            </SelectField>

            <SelectField
              label="Candidate scan (B)"
              value={compareB}
              onChange={(e) => {
                setCompareB(e.target.value);
                void runCompare(compareA, e.target.value);
              }}
            >
              {comparableScans.map((s) => (
                <option key={`cmp-b:${s.id}`} value={s.id}>
                  {scanHeadline(s)} · {shortCommit(s.commit_short, s.commit_sha) || s.ref || s.status}
                </option>
              ))}
            </SelectField>
          </div>

          {compareA === compareB ? (
            <AlertBanner tone="info">Select two distinct finished scans to compute the diff.</AlertBanner>
          ) : compareLoading ? (
            <div className="flex items-center justify-center gap-2 py-8 text-[13px] text-[var(--text-muted)]">
              <Spinner size="sm" /> Computing fingerprint delta…
            </div>
          ) : compareError ? (
            <AlertBanner tone="error">{compareError}</AlertBanner>
          ) : compareResult ? (
            <div className="flex flex-col gap-4">
              <div className="grid grid-cols-3 gap-3">
                <div className="rounded-[6px] border border-[var(--sev-crit-border)] bg-[var(--sev-crit-bg)] p-3 text-center">
                  <div className="font-mono text-[22px] font-bold text-[var(--sev-crit-ink)] tabular-nums">
                    +{compareResult.counts.added}
                  </div>
                  <div className="text-[12px] font-semibold text-[var(--sev-crit-ink)]">New findings</div>
                </div>
                <div className="rounded-[6px] border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] p-3 text-center">
                  <div className="font-mono text-[22px] font-bold text-[var(--status-ok-ink)] tabular-nums">
                    −{compareResult.counts.removed}
                  </div>
                  <div className="text-[12px] font-semibold text-[var(--status-ok-ink)]">Resolved findings</div>
                </div>
                <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-3 text-center">
                  <div className="font-mono text-[22px] font-bold text-[var(--text-primary)] tabular-nums">
                    {compareResult.counts.unchanged}
                  </div>
                  <div className="text-[12px] font-semibold text-[var(--text-muted)]">Unchanged</div>
                </div>
              </div>

              {compareResult.added.length > 0 ? (
                <div>
                  <h3 className="m-0 mb-2 text-[13px] font-semibold text-[var(--sev-crit-ink)]">
                    Introduced in Scan B ({compareResult.added.length})
                  </h3>
                  <ul className="m-0 list-none divide-y divide-[var(--border-subtle)] rounded-[6px] border border-[var(--border-subtle)] p-0">
                    {compareResult.added.slice(0, 15).map((f) => (
                      <li key={f.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12.5px]">
                        <div className="min-w-0">
                          <span className="font-semibold text-[var(--text-primary)]">{f.title}</span>
                          {f.file_path ? (
                            <span className="ml-2 font-mono text-[11.5px] text-[var(--text-muted)]">
                              {f.file_path}{f.line_start ? `:${f.line_start}` : ""}
                            </span>
                          ) : null}
                        </div>
                        <SeverityBadge severity={f.severity} />
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {compareResult.removed.length > 0 ? (
                <div>
                  <h3 className="m-0 mb-2 text-[13px] font-semibold text-[var(--status-ok-ink)]">
                    Resolved since Scan A ({compareResult.removed.length})
                  </h3>
                  <ul className="m-0 list-none divide-y divide-[var(--border-subtle)] rounded-[6px] border border-[var(--border-subtle)] p-0">
                    {compareResult.removed.slice(0, 15).map((f) => (
                      <li key={f.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12.5px]">
                        <div className="min-w-0">
                          <span className="font-semibold text-[var(--text-primary)]">{f.title}</span>
                          {f.file_path ? (
                            <span className="ml-2 font-mono text-[11.5px] text-[var(--text-muted)]">
                              {f.file_path}{f.line_start ? `:${f.line_start}` : ""}
                            </span>
                          ) : null}
                        </div>
                        <Badge size="sm" tone="success">Resolved</Badge>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      </Modal>
    </main>
  );
}
