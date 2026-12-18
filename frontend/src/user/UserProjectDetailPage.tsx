import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { Link, useNavigate, useOutletContext, useParams, useSearchParams } from "react-router-dom";
import {
  RiAddLine,
  RiArrowDownSLine,
  RiArrowRightLine,
  RiArrowRightSLine,
  RiBugLine,
  RiCheckLine,
  RiCloseLine,
  RiDeleteBinLine,
  RiEqualizerLine,
  RiGitBranchLine,
  RiNotification3Line,
  RiPlayFill,
  RiRadarLine,
  RiRobot2Line,
  RiSearchLine,
  RiShieldCheckLine,
  RiTeamLine,
} from "@remixicon/react";
import { LoadingMark } from "../components/LoadingMark";
import { OrbitLoader } from "../components/OrbitLoader";
import { BuiButton } from "../components/boardui/Button";
import { Chip, Counter, StatusDot } from "../components/boardui/Chip";
import {
  BuiPageHeader,
  BuiSearchPill,
  BuiStatRow,
  type BuiStatItem,
} from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import { avatarUrl, formatStatus } from "../lib/avatars";
import { useDocumentTitle } from "../lib/documentTitle";
import {
  findingsCountLabel,
  formatScanDuration,
  relativeTime,
  scanHeadline,
  scanTriggerLabel,
  shortCommit,
} from "../lib/scanDisplay";
import { useWorkspaceWs } from "../lib/useWorkspaceWs";
import { cx } from "@/utils/cx";
import type {
  FindingSuppressionItem,
  GitRef,
  Project,
  ProjectBranchesResponse,
  ProjectMember,
  Scan,
  WorkspaceUserMatch,
} from "../lib/workspace";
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

function scanStatusTone(status: string): "green" | "yellow" | "indigo" | "rose" | "neutral" {
  const s = status.toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "indigo";
}

const INPUT_CLS =
  "h-9 w-full rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-2-regular text-text-primary outline-none transition-colors focus:border-accent-500 focus:ring-2 focus:ring-border-focus-ring disabled:opacity-50";

/** Project-scoped scans — flat BoardUI workspace with heading switcher. */
export function UserProjectDetailPage() {
  const outlet = useOutletContext<{ onOpenMobileNav?: () => void } | null>();
  const { projectId } = useParams();
  const navigate = useNavigate();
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
  const knownScanIdsRef = useRef<Set<string>>(new Set());
  const initialScansLoadedRef = useRef(false);
  const enterTimersRef = useRef<number[]>([]);

  useDocumentTitle(project ? `${project.name} · Scans` : "Scans");

  function hydrateOptionsFromProject(p: Project) {
    const nextBaseUrl = p.base_url || "";
    const nextRequireApproval = Boolean((p as Record<string, unknown>).require_suppression_approval);
    const nextAllowDevScans = Boolean(p.allow_developer_scans);
    const nextSlaCritical = Number((p as Record<string, unknown>).sla_critical_days ?? 7);
    const nextSlaHigh = Number((p as Record<string, unknown>).sla_high_days ?? 14);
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
    if (p.github_default_branch && !scanRef) {
      setScanRef(p.github_default_branch);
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
  }

  async function load(opts?: { hydrateForm?: boolean }) {
    if (!projectId) return;
    const hydrateForm = !!opts?.hydrateForm;
    const [proj, scanData, gh] = await Promise.all([
      api<{ project: Project }>(`/workspace/projects/${projectId}`),
      api<{ items: Scan[] }>(`/workspace/projects/${projectId}/scans`),
      api<{ needs_reauth?: boolean; connected?: boolean }>("/workspace/github/status").catch(() => ({
        needs_reauth: false,
        connected: false,
      })),
    ]);
    setProject(proj.project);
    const items = scanData.items;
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
    setGhNeedsReauth(!!gh.needs_reauth);
    if (hydrateForm) {
      hydrateOptionsFromProject(proj.project);
    }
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
  }

  useEffect(() => {
    initialScansLoadedRef.current = false;
    knownScanIdsRef.current = new Set();
    setEnteringScanIds([]);
    setScans([]);
    setProject(null);
    setBranchInfo(null);
    load({ hydrateForm: true }).catch((err: Error) => setError(err.message));
    return () => {
      enterTimersRef.current.forEach((t) => window.clearTimeout(t));
      enterTimersRef.current = [];
    };
  }, [projectId]);

  useEffect(() => {
    if (!projectId || activeTab !== "governance") return;
    if (selectedInvitee) {
      setUserMatches([]);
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
        load({ hydrateForm: false }).catch(() => undefined);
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
      .then((data) => {
        if (!cancelled) setGitRefs([...(data.branches || []), ...(data.tags || [])]);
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
      diffs.push({
        label: "Scan depth",
        from: formatDepth(savedSnapshot.securityLevel),
        to: formatDepth(securityLevel),
      });
    }
    if (savedSnapshot.scanScope !== scanScope) {
      diffs.push({
        label: "Scan scope",
        from: formatScope(savedSnapshot.scanScope),
        to: formatScope(scanScope),
      });
    }
    if (savedSnapshot.notifyInApp !== notifyInApp || savedSnapshot.notifyEmail !== notifyEmail) {
      diffs.push({
        label: "Notifications",
        from: formatNotify(savedSnapshot.notifyInApp, savedSnapshot.notifyEmail),
        to: formatNotify(notifyInApp, notifyEmail),
      });
    }
    if (project?.github_repo_full_name) {
      const prevAuto = savedSnapshot.autoScan
        ? `Enabled (${savedSnapshot.autoBranch || project.github_default_branch || "default"})`
        : "Off";
      const nextAuto = autoScan
        ? `Enabled (${autoBranch || project.github_default_branch || "default"})`
        : "Off";
      if (prevAuto !== nextAuto) {
        diffs.push({ label: "Auto-scan on push", from: prevAuto, to: nextAuto });
      }
    }
    if (savedSnapshot.scanMode !== scanMode) {
      diffs.push({
        label: "Scan mode",
        from: formatMode(savedSnapshot.scanMode),
        to: formatMode(scanMode),
      });
    }
    if (savedSnapshot.engines.join(",") !== activeEnginesList.join(",")) {
      diffs.push({
        label: "Security modules",
        from: `${savedSnapshot.engines.length} of ${ALL_ENGINE_CATALOG.length} active`,
        to: `${activeEnginesList.length} of ${ALL_ENGINE_CATALOG.length} active`,
      });
    }
    if (savedSnapshot.failSeverity !== failSeverity) {
      diffs.push({
        label: "Severity gate",
        from: formatFailPolicy(savedSnapshot.failSeverity),
        to: formatFailPolicy(failSeverity),
      });
    }
    const nextExcludes = normalizeExcludes(pathExcludes);
    if (savedSnapshot.pathExcludes !== nextExcludes) {
      diffs.push({
        label: "Path excludes",
        from: savedSnapshot.pathExcludes || "None",
        to: nextExcludes || "None",
      });
    }
    const nextBaseUrl = baseUrl.trim();
    if (savedSnapshot.baseUrl !== nextBaseUrl) {
      diffs.push({
        label: "Live Web URL (DAST)",
        from: savedSnapshot.baseUrl || "Not configured",
        to: nextBaseUrl || "Cleared",
      });
    }
    if (
      savedSnapshot.requireSuppressionApproval !== requireSuppressionApproval ||
      savedSnapshot.allowDeveloperScans !== allowDeveloperScans ||
      savedSnapshot.slaCriticalDays !== slaCriticalDays ||
      savedSnapshot.slaHighDays !== slaHighDays
    ) {
      diffs.push({
        label: "Governance & SLA",
        from: `${savedSnapshot.requireSuppressionApproval ? "2-person approval" : "Standard"} · Dev scan ${savedSnapshot.allowDeveloperScans ? "on" : "off"} · ${savedSnapshot.slaCriticalDays}d/${savedSnapshot.slaHighDays}d`,
        to: `${requireSuppressionApproval ? "2-person approval" : "Standard"} · Dev scan ${allowDeveloperScans ? "on" : "off"} · ${slaCriticalDays}d/${slaHighDays}d`,
      });
    }
    return diffs;
  }, [
    savedSnapshot,
    securityLevel,
    scanScope,
    notifyInApp,
    notifyEmail,
    autoScan,
    autoBranch,
    project,
    scanMode,
    activeEnginesList,
    failSeverity,
    pathExcludes,
    baseUrl,
    requireSuppressionApproval,
    allowDeveloperScans,
    slaCriticalDays,
    slaHighDays,
  ]);

  function resetUncommittedOptions() {
    if (project) hydrateOptionsFromProject(project);
    setOptionsSaved(false);
  }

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
      if (!project?.github_repo_full_name && isOwner && target.trim()) body.target = target.trim();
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
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  function onAskScan(e?: FormEvent) {
    e?.preventDefault();
    if (!projectId || busy || !canTriggerScan) return;
    const defaultActive =
      selectedBranch && selectedBranch !== "all"
        ? selectedBranch
        : scanRef.trim() || project?.github_default_branch || "main";
    setScanBranchStrategy("single");
    setMultiBranchSelection((prev) => (prev.length ? prev : [defaultActive]));
    setConfirmOpen(true);
  }

  function onAskSaveOptions() {
    setError(null);
    if (!activeEnginesList.length) {
      setError("Select at least one security module before saving.");
      setShowDeepAdvanced(true);
      return;
    }
    setSaveConfirmOpen(true);
  }

  async function saveOptions() {
    if (!projectId || !project) return;
    setOptionsBusy(true);
    setError(null);
    setOptionsSaved(false);
    try {
      if (!activeEnginesList.length) {
        setError("Select at least one security module before saving.");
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
      if (isOwner) {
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
        const mergedWatched = Array.from(
          new Set(monitoredBranches.length ? monitoredBranches : [primary]),
        );
        patch.monitored_branches = mergedWatched;
      }
      const res = await api<{ project: Project }>(`/workspace/projects/${projectId}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      setProject(res.project);
      hydrateOptionsFromProject(res.project);
      setSaveConfirmOpen(false);
      setOptionsSaved(true);
      window.setTimeout(() => setOptionsSaved(false), 3000);
    } catch (err) {
      setError((err as Error).message);
      setSaveConfirmOpen(false);
    } finally {
      setOptionsBusy(false);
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

  if (error && !project) {
    return (
      <main className="admin-main">
        <div className="notice error" role="alert">
          {error}
        </div>
        <Link to="/user/projects">Back to projects</Link>
      </main>
    );
  }

  if (!project) {
    return (
      <main className="admin-main">
        <LoadingMark label="Loading scans…" />
      </main>
    );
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

  const autoBranchLabel =
    (monitoredBranches.length > 1
      ? monitoredBranches.join(", ")
      : project.auto_scan_branch || project.github_default_branch) || "default branch";
  const branchOptions = gitRefs.filter((r) => r.type === "branch" || !r.type);
  const defaultBranch = project.github_default_branch || "main";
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
  const latestFinished =
    branchScopedScans.find((s) => s.status === "completed" || s.status === "failed") || null;
  const latestFindingsCount = latestFinished?.summary?.findings_count ?? 0;
  const latestSev = latestFinished?.summary?.by_severity || {};
  const latestCritHigh = Number(latestSev.critical || 0) + Number(latestSev.high || 0);
  const latestSha = latestScan ? shortCommit(latestScan.commit_short, latestScan.commit_sha) : null;

  const statItems: BuiStatItem[] = [
    {
      label: selectedBranch === "all" ? "Total scans" : `Scans (${selectedBranch})`,
      value: branchScopedScans.length,
      icon: RiRadarLine,
      delta: !latestScan
        ? "Ready"
        : latestScan.status === "completed" || latestScan.status === "succeeded"
          ? undefined
          : formatStatus(latestScan.status),
      deltaColor: !latestScan
        ? "neutral"
        : latestScan.status === "failed"
          ? "rose"
          : latestScan.status === "running" || latestScan.status === "queued"
            ? "yellow"
            : "neutral",
      subtitle: latestSha || (scanRef || defaultBranch),
    },
    {
      label: "Latest findings",
      value: latestFinished ? latestFindingsCount : 0,
      icon: RiBugLine,
      delta: !latestFinished
        ? "No completed scan"
        : latestFindingsCount === 0
          ? "Clean pass"
          : latestCritHigh > 0
            ? `${latestCritHigh} high+`
            : `${latestFindingsCount} low/med`,
      deltaColor: !latestFinished
        ? "neutral"
        : latestFindingsCount === 0
          ? "lime"
          : latestCritHigh > 0
            ? "rose"
            : "orange",
      subtitle: latestFinished ? relativeTime(latestFinished.finished_at || latestFinished.created_at) || undefined : undefined,
    },
    {
      label: "Scan profile",
      value: formatDepth(securityLevel),
      icon: RiShieldCheckLine,
      delta: formatMode(scanMode),
      deltaColor: scanMode === "rules_plus_ai" ? "blue" : "neutral",
      subtitle: `${activeEnginesList.length}/${ALL_ENGINE_CATALOG.length} modules`,
    },
    {
      label: "Push monitoring",
      value: project.github_repo_full_name ? (autoScan ? "Auto-scan" : "Manual") : "Manual",
      icon: RiGitBranchLine,
      delta: autoScan ? autoBranch || defaultBranch : scanRef.trim() || defaultBranch,
      deltaColor: autoScan ? "lime" : "neutral",
      subtitle: formatScope(scanScope),
    },
  ];

  return (
    <main className="admin-main project-detail-page">
      <div className="projects-wrap flex flex-col gap-5">
        <BuiPageHeader
          breadcrumbs={[
            { label: "Projects", to: "/user/projects" },
            { label: project.name },
          ]}
          title={
            <div className="flex flex-wrap items-center gap-2.5">
              <ProjectSwitcher current={project} variant="heading" />
              <span className="text-text-tertiary font-normal select-none" aria-hidden>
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
                <Chip variant="caption" color={myRole === "auditor" ? "neutral" : "purple"} className="capitalize">
                  {myRole === "auditor" ? "Auditor (Read-only)" : myRole.replace(/_/g, " ")}
                </Chip>
              ) : null}
            </div>
          }
          subtitle={
            <>
              {project.description || "Run security scans and review findings for this repository."}
              {project.github_repo_full_name ? (
                <>
                  {" · "}
                  {project.github_html_url ? (
                    <a href={project.github_html_url} target="_blank" rel="noreferrer">
                      {project.github_repo_full_name}
                    </a>
                  ) : (
                    project.github_repo_full_name
                  )}
                </>
              ) : null}
              {project.auto_scan_on_push ? (
                <>
                  {" · "}
                  Auto-scan on <code>{autoBranchLabel}</code>
                </>
              ) : null}
            </>
          }
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {optionsSaved && (
                <Chip variant="bold" color="lime">
                  Options saved
                </Chip>
              )}
              {pendingChanges.length > 0 && !showOptions && (
                <Chip variant="bold" color="yellow">
                  {pendingChanges.length} unsaved
                </Chip>
              )}
              {canEditProject ? (
                <BuiButton
                  type="button"
                  variant="secondary"
                  leadingIcon={RiEqualizerLine}
                  aria-expanded={showOptions}
                  onClick={() => setShowOptions((v) => !v)}
                >
                  {showOptions ? "Hide options" : "Edit options"}
                </BuiButton>
              ) : null}
              {canTriggerScan ? (
                <BuiButton
                  type="button"
                  variant="primary"
                  leadingIcon={RiPlayFill}
                  disabled={busy}
                  onClick={() => onAskScan()}
                >
                  {busy ? "Starting…" : "Scan now"}
                </BuiButton>
              ) : (
                <Chip variant="caption" color="neutral">
                  {myRole === "auditor"
                    ? "Read-only access"
                    : ownerGhNeedsReauth || ownerGhDisconnected
                      ? "Owner GitHub required"
                      : "Scan restricted to Lead/Owner"}
                </Chip>
              )}
            </div>
          }
          onOpenMobileNav={outlet?.onOpenMobileNav}
        />

        {isOwner && (ownerGhNeedsReauth || ownerGhDisconnected) ? (
          <div className="notice warning !m-0" role="status">
            {ownerGhDisconnected
              ? "Connect GitHub before scanning this linked repository."
              : "Reconnect GitHub — authorization expired or missing repo scope."}{" "}
            <Link to="/user/projects/new">Reconnect on New project</Link>
          </div>
        ) : !isOwner && scanBlockedReason ? (
          <div className="notice info !m-0" role="status">
            {scanBlockedReason}
          </div>
        ) : null}

        {error ? (
          <div className="notice error !m-0" role="alert">
            {error}
          </div>
        ) : null}

        {/* KPI Metric Strip — consistent with Dashboard & Report */}
        <BuiStatRow items={statItems} />

        {/* Single-surface Options Drawer / Panel (no boxes inside boxes) */}
        {showOptions ? (
          <section
            aria-label="Project and scan options"
            className="overflow-hidden rounded-xl border border-separator-border bg-background-primary-default shadow-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border bg-background-secondary-default/65 px-4 py-3">
              <div className="flex flex-col gap-0.5">
                <h2 className="m-0 text-body-semibold text-text-primary">Scan &amp; project options</h2>
                <p className="m-0 text-caption-1-regular text-text-secondary">
                  Configure core scan defaults below, or expand advanced modules and governance policies.
                </p>
              </div>
              <div className="flex items-center gap-2">
                {pendingChanges.length > 0 && (
                  <Chip variant="caption" color="blue">
                    {pendingChanges.length} modified
                  </Chip>
                )}
                <button
                  type="button"
                  aria-label="Close options"
                  onClick={() => setShowOptions(false)}
                  className="inline-flex size-7 cursor-pointer items-center justify-center rounded-lg border border-border-button-default bg-background-primary-default text-text-secondary hover:text-text-primary"
                >
                  <RiCloseLine className="size-4" aria-hidden />
                </button>
              </div>
            </div>

            <div className="divide-y divide-separator-border">
              {/* Primary Controls Grid (hairline columns, no inner boxes) */}
              <div className="grid grid-cols-1 gap-5 p-4 lg:grid-cols-2 lg:gap-x-8">
                {/* 1. Scan depth */}
                <div className="flex flex-col gap-2">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-body-2-semibold text-text-primary">Scan depth</span>
                    <span className="text-caption-1-regular text-text-tertiary">Rule pack coverage</span>
                  </div>
                  <div
                    className="grid grid-cols-3 gap-1 rounded-xl bg-background-secondary-default p-1"
                    role="radiogroup"
                    aria-label="Scan depth"
                  >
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
                            "flex cursor-pointer flex-col items-start gap-0.5 rounded-lg border px-2.5 py-1.5 text-start transition-all outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                            active
                              ? "border-separator-border bg-background-primary-default text-text-primary shadow-card"
                              : "border-transparent bg-transparent text-text-secondary hover:text-text-primary",
                          )}
                        >
                          <span className="text-body-2-medium text-text-primary">{opt.label}</span>
                          <span className="text-caption-2-regular text-text-tertiary">{opt.hint}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* 2. Scope */}
                <div className="flex flex-col gap-2">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-body-2-semibold text-text-primary">Scan scope</span>
                    <span className="text-caption-1-regular text-text-tertiary">Files analyzed</span>
                  </div>
                  <div
                    className="grid grid-cols-1 gap-1 rounded-xl bg-background-secondary-default p-1 sm:grid-cols-2"
                    role="radiogroup"
                    aria-label="Scan scope"
                  >
                    {(
                      [
                        { id: "full", label: "Full repository", hint: "Entire codebase at ref" },
                        { id: "changed", label: "Changed files only", hint: "Faster diff-scoped pass" },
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
                            "flex cursor-pointer flex-col items-start gap-0.5 rounded-lg border px-2.5 py-1.5 text-start transition-all outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                            active
                              ? "border-separator-border bg-background-primary-default text-text-primary shadow-card"
                              : "border-transparent bg-transparent text-text-secondary hover:text-text-primary",
                          )}
                        >
                          <span className="text-body-2-medium text-text-primary">{opt.label}</span>
                          <span className="text-caption-2-regular text-text-tertiary">{opt.hint}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* 3. Branch or tag */}
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <label htmlFor="scan-ref-select" className="text-body-2-semibold text-text-primary">
                      Branch or tag
                    </label>
                    <span className="text-caption-1-regular text-text-tertiary">Used for next scan</span>
                  </div>
                  <select
                    id="scan-ref-select"
                    value={scanRef || defaultBranch}
                    disabled={refsLoading}
                    onChange={(e) => setScanRef(e.target.value)}
                    className={INPUT_CLS}
                  >
                    <option value={defaultBranch}>{defaultBranch} (default)</option>
                    {gitRefs
                      .filter((r) => r.name !== defaultBranch)
                      .map((r) => (
                        <option key={`${r.type}:${r.name}`} value={r.name}>
                          {r.name} ({r.type})
                        </option>
                      ))}
                  </select>
                </div>

                {/* 4. Notifications */}
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-body-2-semibold text-text-primary">
                      <RiNotification3Line className="size-3.5 text-text-tertiary" aria-hidden />
                      Notify when finished
                    </span>
                    <span className="text-caption-1-regular text-text-tertiary">Delivery channels</span>
                  </div>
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
                          "flex h-9 cursor-pointer items-center justify-between rounded-lg border px-2.5 text-body-2-medium transition-colors",
                          ch.checked
                            ? "border-accent-500 bg-accent-50/45 text-text-primary dark:bg-accent-950/25"
                            : "border-border-button-default bg-background-secondary-default/40 text-text-secondary hover:border-border-button-hover",
                        )}
                      >
                        <span>{ch.label}</span>
                        <span
                          className={cx(
                            "flex size-4 items-center justify-center rounded border",
                            ch.checked
                              ? "border-accent-500 bg-accent-500 text-white"
                              : "border-border-button-default bg-background-primary-default text-transparent",
                          )}
                        >
                          <RiCheckLine className="size-3" aria-hidden />
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* 5. Auto-scan on push row + multi-branch monitoring */}
              {project.github_repo_full_name ? (
                <div className="flex flex-col gap-3 px-4 py-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-col gap-0.5">
                      <span className="text-body-2-semibold text-text-primary">Auto-scan on push</span>
                      <span className="text-caption-1-regular text-text-tertiary">
                        Automatically trigger webhook scans when commits land on any watched branch.
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={autoScan}
                        disabled={ghNeedsReauth}
                        onClick={() => setAutoScan((v) => !v)}
                        className={cx(
                          "inline-flex h-8 cursor-pointer items-center gap-2 rounded-lg border px-3 text-body-2-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
                          autoScan
                            ? "border-accent-500 bg-accent-50/45 text-text-primary dark:bg-accent-950/25"
                            : "border-border-button-default bg-background-secondary-default/50 text-text-secondary hover:border-border-button-hover",
                        )}
                      >
                        <span
                          className={cx(
                            "flex size-4 items-center justify-center rounded border",
                            autoScan
                              ? "border-accent-500 bg-accent-500 text-white"
                              : "border-border-button-default bg-background-primary-default text-transparent",
                          )}
                        >
                          <RiCheckLine className="size-3" aria-hidden />
                        </span>
                        <span>{autoScan ? "Enabled" : "Off"}</span>
                      </button>
                      <select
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
                        className="h-8 min-w-[160px] rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-text-primary outline-none disabled:opacity-50 focus:border-accent-500 focus:ring-2 focus:ring-border-focus-ring"
                      >
                        <option value={defaultBranch}>{defaultBranch} (default)</option>
                        {branchOptions
                          .filter((r) => r.name !== defaultBranch)
                          .map((r) => (
                            <option key={`auto:${r.name}`} value={r.name}>
                              {r.name}
                            </option>
                          ))}
                      </select>
                    </div>
                  </div>
                  {autoScan ? (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-caption-1-medium text-text-tertiary">Watched branches:</span>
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
                              "inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-full border px-2.5 font-mono text-[11px] transition-colors",
                              checked
                                ? "border-accent-500 bg-accent-500 text-white"
                                : "border-border-button-default bg-background-secondary-default/50 text-text-secondary hover:border-border-button-hover",
                            )}
                          >
                            {checked ? <RiCheckLine className="size-3" aria-hidden /> : null}
                            <span>{bName}</span>
                          </button>
                        );
                      })}
                    </div>
                  ) : null}
                </div>
              ) : null}

              {/* Collapsible Advanced options */}
              <div>
                <button
                  type="button"
                  aria-expanded={showDeepAdvanced}
                  onClick={() => setShowDeepAdvanced((v) => !v)}
                  className="flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 bg-transparent px-4 py-3 text-start transition-colors hover:bg-background-secondary-default/55 border-0"
                >
                  <div className="flex flex-col gap-0.5">
                    <span className="text-body-2-semibold text-text-primary">Advanced options</span>
                    <span className="text-caption-1-regular text-text-tertiary">
                      Scan mode ({formatMode(scanMode)}), coverage ({activeEnginesList.length}/{ALL_ENGINE_CATALOG.length} modules), excludes, severity gate, DAST &amp; SLA
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Chip variant="caption" color="blue">
                      {formatMode(scanMode)}
                    </Chip>
                    <Chip variant="caption" color="neutral">
                      {activeEnginesList.length}/{ALL_ENGINE_CATALOG.length} modules
                    </Chip>
                    <RiArrowDownSLine
                      className={cx(
                        "size-4 text-text-secondary transition-transform duration-200",
                        showDeepAdvanced && "rotate-180",
                      )}
                      aria-hidden
                    />
                  </div>
                </button>

                {showDeepAdvanced ? (
                  <div className="flex flex-col gap-5 border-t border-separator-border bg-background-secondary-default/25 p-4">
                    {/* Scan mode */}
                    <div className="flex flex-col gap-2">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <span className="text-body-2-semibold text-text-primary">Scan mode</span>
                        <span className="text-caption-1-regular text-text-tertiary">
                          AI executive summary &amp; remediations active by default
                        </span>
                      </div>
                      <div
                        className="grid grid-cols-1 gap-1 rounded-xl bg-background-secondary-default p-1 sm:grid-cols-2"
                        role="radiogroup"
                        aria-label="Scan mode"
                      >
                        {[
                          {
                            id: "rules_plus_ai" as const,
                            label: "Rules + AI",
                            hint: "Full security modules + AI executive summary & remediations",
                          },
                          {
                            id: "rules_only" as const,
                            label: "Rules only",
                            hint: "Deterministic static, dependency & secrets checks without AI",
                          },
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
                                "flex cursor-pointer flex-col items-start gap-0.5 rounded-lg border px-3 py-2 text-start transition-all",
                                active
                                  ? "border-separator-border bg-background-primary-default text-text-primary shadow-card"
                                  : "border-transparent bg-transparent text-text-secondary hover:text-text-primary",
                              )}
                            >
                              <span className="text-body-2-medium text-text-primary">{m.label}</span>
                              <span className="text-caption-2-regular text-text-tertiary">{m.hint}</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Coverage modules */}
                    <div className="flex flex-col gap-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-body-2-semibold text-text-primary">
                          Security coverage modules ({activeEnginesList.length}/{ALL_ENGINE_CATALOG.length})
                        </span>
                        <div className="flex items-center gap-1.5">
                          <BuiButton type="button" variant="secondary" size="xs" onClick={() => setEngines(buildEnginesMap())}>
                            Select all
                          </BuiButton>
                          <BuiButton type="button" variant="ghost" size="xs" onClick={() => setEngines(buildEnginesMap(CORE_ENGINE_KEYS))}>
                            Core only (3)
                          </BuiButton>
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
                                "flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-start transition-colors",
                                checked
                                  ? "border-accent-500 bg-accent-50/35 text-text-primary dark:bg-accent-950/20"
                                  : "border-separator-border bg-background-secondary-default/45 text-text-tertiary hover:text-text-secondary",
                              )}
                            >
                              <span className="min-w-0 truncate">
                                <span className="block truncate text-body-2-medium text-text-primary">{item.label}</span>
                                <span className="block truncate text-caption-2-regular text-text-tertiary">{item.category}</span>
                              </span>
                              <span
                                className={cx(
                                  "flex size-4 shrink-0 items-center justify-center rounded border",
                                  checked
                                    ? "border-accent-500 bg-accent-500 text-white"
                                    : "border-border-button-default bg-background-primary-default text-transparent",
                                )}
                              >
                                <RiCheckLine className="size-3" aria-hidden />
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Policy & Targets */}
                    <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">Severity gate policy</span>
                        <select
                          value={failSeverity}
                          onChange={(e) => setFailSeverity(e.target.value as typeof failSeverity)}
                          className={INPUT_CLS}
                        >
                          <option value="off">Off (always report)</option>
                          <option value="critical">Fail if ≥ critical</option>
                          <option value="high">Fail if ≥ high</option>
                          <option value="medium">Fail if ≥ medium</option>
                        </select>
                      </label>

                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">
                          Target override {project.github_repo_full_name ? "(locked to repo)" : "(next scan)"}
                        </span>
                        <input
                          value={project.github_repo_full_name ? project.github_repo_full_name : target}
                          onChange={(e) => setTarget(e.target.value)}
                          disabled={Boolean(project.github_repo_full_name) || !isOwner}
                          placeholder={project.github_repo_full_name || "Optional path or URL"}
                          maxLength={512}
                          className={cx(INPUT_CLS, (project.github_repo_full_name || !isOwner) && "opacity-65")}
                        />
                      </label>

                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">
                          Live Web Application URL (DAST Target){!isOwner ? " · Owner only" : ""}
                        </span>
                        <input
                          type="url"
                          placeholder="https://app.example.com"
                          value={baseUrl}
                          disabled={!isOwner}
                          onChange={(e) => setBaseUrl(e.target.value)}
                          className={cx(INPUT_CLS, !isOwner && "opacity-65")}
                        />
                      </label>

                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">Path excludes (one per line)</span>
                        <textarea
                          rows={2}
                          value={pathExcludes}
                          onChange={(e) => setPathExcludes(e.target.value)}
                          placeholder={"node_modules/**\nvendor/**"}
                          className="w-full rounded-lg border border-border-button-default bg-background-primary-default px-2.5 py-1.5 font-mono text-caption-1-regular text-text-primary outline-none focus:border-accent-500 focus:ring-2 focus:ring-border-focus-ring"
                        />
                      </label>
                    </div>

                    {/* Governance & SLA */}
                    <div className="flex flex-col gap-2.5 border-t border-separator-border pt-3.5">
                      <span className="inline-flex items-center gap-1.5 text-body-2-semibold text-text-primary">
                        <RiShieldCheckLine className="size-4 text-accent-500" aria-hidden />
                        Governance &amp; SLA Policy
                        {!isOwner ? (
                          <Chip variant="caption" color="neutral">
                            Owner only
                          </Chip>
                        ) : null}
                      </span>
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 sm:items-end">
                        <label className={cx("flex items-center gap-2 text-body-2-regular text-text-primary", isOwner ? "cursor-pointer" : "cursor-not-allowed opacity-65")}>
                          <input
                            type="checkbox"
                            checked={requireSuppressionApproval}
                            disabled={!isOwner}
                            onChange={(e) => setRequireSuppressionApproval(e.target.checked)}
                            className="size-4 accent-accent-600"
                          />
                          <span>Require two-person suppression approval</span>
                        </label>
                        <label className={cx("flex items-center gap-2 text-body-2-regular text-text-primary", isOwner ? "cursor-pointer" : "cursor-not-allowed opacity-65")}>
                          <input
                            type="checkbox"
                            checked={allowDeveloperScans}
                            disabled={!isOwner}
                            onChange={(e) => setAllowDeveloperScans(e.target.checked)}
                            className="size-4 accent-accent-600"
                          />
                          <span>Allow developers to trigger scans</span>
                        </label>
                        <label className="flex flex-col gap-1">
                          <span className="text-caption-1-medium text-text-secondary">Critical SLA (days)</span>
                          <input
                            type="number"
                            min={1}
                            max={90}
                            disabled={!isOwner}
                            value={slaCriticalDays}
                            onChange={(e) => setSlaCriticalDays(Number(e.target.value))}
                            className="h-8 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-medium text-text-primary outline-none disabled:opacity-65 focus:ring-2 focus:ring-border-focus-ring"
                          />
                        </label>
                        <label className="flex flex-col gap-1">
                          <span className="text-caption-1-medium text-text-secondary">High SLA (days)</span>
                          <input
                            type="number"
                            min={1}
                            max={180}
                            disabled={!isOwner}
                            value={slaHighDays}
                            onChange={(e) => setSlaHighDays(Number(e.target.value))}
                            className="h-8 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-medium text-text-primary outline-none disabled:opacity-65 focus:ring-2 focus:ring-border-focus-ring"
                          />
                        </label>
                      </div>
                    </div>

                    {/* AutoFix Bot shortcut */}
                    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-separator-border pt-3.5">
                      <div className="flex items-start gap-2.5">
                        <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border-button-default bg-background-secondary-default text-accent-600 dark:text-accent-400">
                          <RiRobot2Line className="size-4" aria-hidden />
                        </span>
                        <div className="flex flex-col">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-body-2-semibold text-text-primary">AutoFix Bot</span>
                            <Chip variant="caption" color="purple">
                              veritas-autofix[bot]
                            </Chip>
                          </div>
                          <span className="text-caption-1-regular text-text-secondary">
                            Configure automated fix PRs after scans, batch manifest upgrades, and PR /veritas commands.
                          </span>
                        </div>
                      </div>
                      <Link
                        to="/user/autofix"
                        className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-border-button-default bg-background-primary-default px-3 text-body-2-semibold text-text-primary no-underline transition-colors hover:border-border-button-hover hover:bg-background-secondary-default"
                      >
                        <span>Configure AutoFix Bot</span>
                        <RiArrowRightSLine className="size-4 text-text-tertiary" aria-hidden />
                      </Link>
                    </div>

                    {/* Danger zone (Owner only) */}
                    {isOwner ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-separator-border pt-3.5">
                      <div className="flex flex-col">
                        <span className="text-body-2-semibold text-text-error-primary">Delete project</span>
                        <span className="text-caption-1-regular text-text-secondary">
                          Permanently remove this project and its complete scan history.
                        </span>
                      </div>
                      <BuiButton
                        type="button"
                        variant="danger"
                        size="small"
                        leadingIcon={RiDeleteBinLine}
                        onClick={async () => {
                          if (!project) return;
                          if (!confirm(`Delete project "${project.name}" and all its scans? This cannot be undone.`)) {
                            return;
                          }
                          try {
                            await api(`/workspace/projects/${project.id}`, { method: "DELETE" });
                            navigate("/user/projects");
                          } catch (err) {
                            setError((err as Error).message);
                          }
                        }}
                      >
                        Delete project
                      </BuiButton>
                    </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-separator-border bg-background-secondary-default/45 px-4 py-2.5">
              <span className="text-caption-1-regular text-text-secondary">
                {pendingChanges.length > 0
                  ? `${pendingChanges.length} setting${pendingChanges.length === 1 ? "" : "s"} modified — review before saving.`
                  : "All options match your saved project configuration."}
              </span>
              <div className="flex items-center gap-2">
                <BuiButton
                  type="button"
                  variant="secondary"
                  size="small"
                  onClick={() => {
                    resetUncommittedOptions();
                    setShowOptions(false);
                  }}
                >
                  Cancel
                </BuiButton>
                <BuiButton
                  type="button"
                  variant="primary"
                  size="small"
                  disabled={optionsBusy}
                  onClick={onAskSaveOptions}
                >
                  {optionsBusy ? "Saving…" : "Save changes"}
                </BuiButton>
              </div>
            </div>
          </section>
        ) : null}

        {/* Unified Workspace Panel: Scans + Team & Governance */}
        <section className="flex w-full flex-col overflow-hidden rounded-xl border border-border-table bg-background-primary-default">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border px-4">
            <div role="tablist" aria-label="Project sections" className="flex items-center gap-4">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "scans"}
                onClick={() => setActiveTab("scans")}
                className={cx(
                  "inline-flex cursor-pointer items-center gap-2 border-0 border-b-2 bg-transparent py-2.5 text-body-medium outline-none transition-colors",
                  activeTab === "scans"
                    ? "border-accent-500 text-text-primary"
                    : "border-transparent text-text-secondary hover:text-text-primary",
                )}
              >
                <RiRadarLine className="size-4 text-text-tertiary" aria-hidden />
                <span>Scan history</span>
                <Counter color={activeTab === "scans" ? "primary" : "neutral"}>{scans.length}</Counter>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "governance"}
                onClick={() => setActiveTab("governance")}
                className={cx(
                  "inline-flex cursor-pointer items-center gap-2 border-0 border-b-2 bg-transparent py-2.5 text-body-medium outline-none transition-colors",
                  activeTab === "governance"
                    ? "border-accent-500 text-text-primary"
                    : "border-transparent text-text-secondary hover:text-text-primary",
                )}
              >
                <RiTeamLine className="size-4 text-text-tertiary" aria-hidden />
                <span>Team &amp; Governance</span>
                <Counter>{members.length}</Counter>
                {pendingApprovals > 0 && (
                  <Chip variant="caption" color="orange">
                    {pendingApprovals} pending
                  </Chip>
                )}
              </button>
            </div>

            <div className="flex items-center gap-2 py-2">
              {activeTab === "scans" && scans.length > 0 && (
                <BuiSearchPill
                  value={scanSearch}
                  onChange={setScanSearch}
                  placeholder="Search commits or status…"
                  className="h-8 min-w-[200px]"
                />
              )}
              {failSeverity !== "off" && (
                <Chip variant="caption" color="orange">
                  Gate ≥ {failSeverity}
                </Chip>
              )}
            </div>
          </div>

          {activeTab === "scans" ? (
            !filteredScans.length ? (
              <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
                <p className="m-0 text-body-semibold text-text-primary">
                  {scans.length ? "No scans match your search" : "No scans yet"}
                </p>
                <p className="m-0 max-w-md text-body-2-regular text-text-secondary">
                  {scans.length
                    ? "Try clearing the search query to see every recorded run."
                    : "Start a manual scan above or enable auto-scan on push to monitor every commit."}
                </p>
              </div>
            ) : (
              <div className="w-full overflow-x-auto">
                <table className="bui-table">
                  <thead>
                    <tr>
                      <th>Scan / Commit</th>
                      <th>Status</th>
                      <th>Trigger</th>
                      <th>Findings</th>
                      <th>Duration</th>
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
                            "cursor-pointer transition-colors hover:bg-background-secondary-default/70",
                            entering && "animate-number-fade",
                          )}
                        >
                          <td>
                            <div className="flex min-w-0 items-center gap-2.5">
                              <span className="flex size-7 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-background-secondary-default text-text-secondary">
                                {scanning ? (
                                  <OrbitLoader size="sm" />
                                ) : (
                                  <RiRadarLine className="size-3.5" aria-hidden />
                                )}
                              </span>
                              <div className="min-w-0">
                                <span className="block max-w-[440px] truncate text-body-medium text-text-primary">
                                  {headline}
                                </span>
                                <span className="flex flex-wrap items-center gap-1.5 text-caption-1-regular text-text-tertiary">
                                  <span className="inline-flex items-center gap-1 rounded bg-background-tertiary-default px-1.5 py-px font-mono text-[11px] text-text-secondary">
                                    <RiGitBranchLine className="size-3" aria-hidden />
                                    {scan.ref || defaultBranch}
                                  </span>
                                  {sha ? <code className="font-mono text-accent-600 dark:text-accent-400">{sha}</code> : <span>—</span>}
                                  {when && <span>· {when}</span>}
                                  {scanning && <span className="font-medium text-accent-500">· {percent}%</span>}
                                </span>
                              </div>
                            </div>
                          </td>
                          <td>
                            <StatusDot tone={scanStatusTone(scan.status)} label={scan.status.toLowerCase()} />
                          </td>
                          <td className="text-body-2-regular text-text-secondary">{scanTriggerLabel(scan)}</td>
                          <td>
                            {scanning ? (
                              <span className="inline-flex items-center gap-1.5 text-caption-1-medium text-text-secondary">
                                <OrbitLoader size="sm" />
                                Running
                              </span>
                            ) : findingsLabel === "—" || findingsLabel === "…" ? (
                              <span className="text-text-tertiary">{findingsLabel}</span>
                            ) : findingsLabel === "0" ? (
                              <Chip variant="caption" color="lime">
                                0 findings
                              </Chip>
                            ) : (
                              <Chip variant="caption" color="rose">
                                {findingsLabel} findings
                              </Chip>
                            )}
                          </td>
                          <td className="tabular-nums text-body-2-regular text-text-secondary">
                            {formatScanDuration(scan)}
                          </td>
                          <td className="text-right">
                            {scanning && canTriggerScan ? (
                              <BuiButton
                                type="button"
                                variant="danger"
                                size="xs"
                                disabled={!!scan.cancel_requested}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void cancelScan(scan.id);
                                }}
                              >
                                {scan.cancel_requested ? "Cancelling…" : "Cancel"}
                              </BuiButton>
                            ) : (
                              <BuiButton
                                type="button"
                                variant="ghost"
                                size="small"
                                trailingIcon={RiArrowRightSLine}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  navigate(href);
                                }}
                              >
                                Report
                              </BuiButton>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          ) : (
            <div className="grid grid-cols-1 divide-y divide-separator-border lg:grid-cols-2 lg:divide-x lg:divide-y-0">
              {/* Project Members */}
              <div className="flex flex-col gap-3 p-4">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="m-0 text-body-semibold text-text-primary">Project Members (RBAC)</h3>
                    <p className="m-0 text-caption-1-regular text-text-tertiary">
                      Search by @username, name, or email, send an invite notification, and track live status.
                    </p>
                  </div>
                  <Counter>{members.length}</Counter>
                </div>

                {inviteError ? (
                  <p className="notice error !m-0" role="alert">
                    {inviteError}
                  </p>
                ) : null}

                {inviteNotice ? (
                  <p className="notice success !m-0" role="status">
                    {inviteNotice}
                  </p>
                ) : null}

                {canManageTeam ? (
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap gap-2">
                      <div className="relative min-w-[200px] flex-1">
                        {selectedInvitee ? (
                          <div className="flex h-9 items-center justify-between gap-2 rounded-lg border border-accent-500 bg-accent-50/35 px-2.5 dark:bg-accent-950/25">
                            <span className="flex min-w-0 items-center gap-2">
                              <img
                                src={avatarUrl(selectedInvitee.avatar)}
                                alt=""
                                className="size-5 shrink-0 rounded-full object-cover"
                              />
                              <span className="truncate text-body-2-semibold text-text-primary">
                                {selectedInvitee.display_name}
                              </span>
                              {selectedInvitee.username ? (
                                <span className="truncate font-mono text-caption-1-regular text-text-secondary">
                                  @{selectedInvitee.username}
                                </span>
                              ) : null}
                            </span>
                            <button
                              type="button"
                              aria-label="Clear selected user"
                              onClick={() => {
                                setSelectedInvitee(null);
                                setInviteEmail("");
                              }}
                              className="inline-flex size-5 cursor-pointer items-center justify-center rounded-full border-0 bg-transparent text-text-secondary hover:text-text-primary"
                            >
                              <RiCloseLine className="size-3.5" aria-hidden />
                            </button>
                          </div>
                        ) : (
                          <div className="flex h-9 items-center gap-2 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 focus-within:border-accent-500 focus-within:ring-2 focus-within:ring-border-focus-ring">
                            <RiSearchLine className="size-3.5 shrink-0 text-text-tertiary" aria-hidden />
                            <input
                              type="text"
                              placeholder="Search @username, name, or email…"
                              value={inviteEmail}
                              onChange={(e) => {
                                setInviteEmail(e.target.value);
                                setInviteError(null);
                                setInviteNotice(null);
                              }}
                              className="h-full min-w-0 flex-1 border-0 bg-transparent text-body-2-regular text-text-primary outline-none"
                            />
                          </div>
                        )}

                        {!selectedInvitee && (searchingUsers || userMatches.length > 0) && inviteEmail.trim() ? (
                          <div className="absolute left-0 right-0 top-[calc(100%+4px)] z-30 overflow-hidden rounded-xl border border-border-button-default bg-background-primary-default shadow-dropdown">
                            {searchingUsers ? (
                              <p className="m-0 px-3 py-2 text-caption-1-regular text-text-tertiary">
                                Finding matching accounts…
                              </p>
                            ) : (
                              <ul className="m-0 max-h-56 list-none divide-y divide-separator-border overflow-y-auto p-0">
                                {userMatches.map((match) => {
                                  const already = Boolean(match.existing_role);
                                  return (
                                    <li key={match.id}>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setSelectedInvitee(match);
                                          setInviteEmail(match.username ? `@${match.username}` : match.display_name);
                                          setUserMatches([]);
                                        }}
                                        className="flex w-full cursor-pointer items-center justify-between gap-2.5 border-0 bg-transparent px-3 py-2 text-left hover:bg-background-secondary-default"
                                      >
                                        <span className="flex min-w-0 items-center gap-2.5">
                                          <img
                                            src={avatarUrl(match.avatar)}
                                            alt=""
                                            className="size-7 shrink-0 rounded-full object-cover"
                                          />
                                          <span className="flex min-w-0 flex-col">
                                            <span className="truncate text-body-2-semibold text-text-primary">
                                              {match.display_name}{" "}
                                              {match.username ? (
                                                <span className="font-mono font-normal text-text-secondary">
                                                  @{match.username}
                                                </span>
                                              ) : null}
                                            </span>
                                            <span className="truncate text-[11px] text-text-tertiary">
                                              {match.email_hint}
                                            </span>
                                          </span>
                                        </span>
                                        {already ? (
                                          <Chip variant="caption" color="neutral" className="capitalize">
                                            {match.existing_invite_status || "member"} · {match.existing_role}
                                          </Chip>
                                        ) : (
                                          <Chip variant="caption" color="blue">
                                            Select
                                          </Chip>
                                        )}
                                      </button>
                                    </li>
                                  );
                                })}
                              </ul>
                            )}
                          </div>
                        ) : null}
                      </div>

                      <select
                        aria-label="Member role"
                        value={inviteRole}
                        onChange={(e) => setInviteRole(e.target.value as "security_lead" | "developer" | "auditor")}
                        className="h-9 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-text-primary outline-none focus:border-accent-500 focus:ring-2 focus:ring-border-focus-ring"
                      >
                        {isOwner ? <option value="security_lead">Security Lead</option> : null}
                        <option value="developer">Developer</option>
                        <option value="auditor">Auditor (Read-Only)</option>
                      </select>

                      <BuiButton
                        type="button"
                        variant="primary"
                        size="medium"
                        leadingIcon={RiAddLine}
                        disabled={inviteBusy || (!selectedInvitee && !inviteEmail.trim())}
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
                              {
                                method: "POST",
                                body: JSON.stringify(body),
                              },
                            );
                            setMembers((prev) => [
                              ...prev.filter((m) => m.user_id !== res.member.user_id),
                              res.member,
                            ]);
                            setInviteEmail("");
                            setSelectedInvitee(null);
                            setUserMatches([]);
                            const who = res.member.username
                              ? `@${res.member.username}`
                              : res.member.display_name || res.member.email;
                            setInviteNotice(
                              res.member.invite_status === "pending"
                                ? `Invitation & email sent to ${who}. They were notified to confirm or deny.`
                                : `${who} updated on project.`,
                            );
                          } catch (err) {
                            setInviteError((err as Error).message || "Could not add or invite member.");
                          } finally {
                            setInviteBusy(false);
                          }
                        }}
                      >
                        {inviteBusy ? "Inviting…" : "Send invite"}
                      </BuiButton>
                    </div>
                  </div>
                ) : null}

                <ul className="m-0 list-none divide-y divide-separator-border border-t border-separator-border p-0">
                  {members.map((m) => {
                    const invStatus = (m.invite_status || "accepted").toLowerCase();
                    const rowBusy = memberActionBusyId === m.user_id;
                    const canEditRow =
                      m.role !== "owner" &&
                      canManageTeam &&
                      (isOwner || m.role !== "security_lead");
                    return (
                      <li key={m.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <img
                            src={avatarUrl(m.avatar)}
                            alt=""
                            className="size-7 shrink-0 rounded-full object-cover"
                          />
                          <div className="flex min-w-0 flex-col">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-body-2-semibold text-text-primary">
                                {m.display_name || m.username || m.email}
                              </span>
                              {m.username ? (
                                <span className="font-mono text-[11px] text-text-tertiary">
                                  @{m.username}
                                </span>
                              ) : null}
                              <Chip variant="caption" color={m.role === "owner" ? "blue" : m.role === "security_lead" ? "purple" : "neutral"}>
                                {m.role.replace(/_/g, " ")}
                              </Chip>
                              {m.role !== "owner" ? (
                                <StatusDot
                                  tone={
                                    invStatus === "accepted"
                                      ? "green"
                                      : invStatus === "declined"
                                        ? "rose"
                                        : "yellow"
                                  }
                                  label={
                                    invStatus === "accepted"
                                      ? "Active"
                                      : invStatus === "declined"
                                        ? "Declined"
                                        : "Pending"
                                  }
                                />
                              ) : null}
                            </div>
                            <span className="truncate text-[11px] text-text-tertiary">{m.email}</span>
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5">
                          {canEditRow ? (
                            <select
                              aria-label={`Role for ${m.display_name || m.email}`}
                              value={m.role}
                              disabled={rowBusy}
                              onChange={async (e) => {
                                if (!projectId) return;
                                const nextRole = e.target.value;
                                setMemberActionBusyId(m.user_id);
                                setInviteError(null);
                                try {
                                  const res = await api<{ member: ProjectMember }>(
                                    `/workspace/projects/${projectId}/members/${m.user_id}`,
                                    {
                                      method: "PATCH",
                                      body: JSON.stringify({ role: nextRole }),
                                    },
                                  );
                                  setMembers((prev) =>
                                    prev.map((x) => (x.user_id === m.user_id ? res.member : x)),
                                  );
                                } catch (err) {
                                  setInviteError((err as Error).message || "Could not update role.");
                                } finally {
                                  setMemberActionBusyId(null);
                                }
                              }}
                              className="h-7 rounded-md border border-border-button-default bg-background-primary-default px-2 text-caption-1-medium text-text-primary outline-none"
                            >
                              {isOwner ? <option value="security_lead">Security Lead</option> : null}
                              <option value="developer">Developer</option>
                              <option value="auditor">Auditor</option>
                            </select>
                          ) : null}

                          {canManageTeam && invStatus !== "accepted" ? (
                            <BuiButton
                              type="button"
                              variant="secondary"
                              size="xs"
                              disabled={rowBusy}
                              onClick={async () => {
                                if (!projectId) return;
                                setMemberActionBusyId(m.user_id);
                                setInviteError(null);
                                setInviteNotice(null);
                                try {
                                  const res = await api<{ member: ProjectMember }>(
                                    `/workspace/projects/${projectId}/members/${m.user_id}`,
                                    {
                                      method: "PATCH",
                                      body: JSON.stringify({ role: m.role, resend_invite: true }),
                                    },
                                  );
                                  setMembers((prev) =>
                                    prev.map((x) => (x.user_id === m.user_id ? res.member : x)),
                                  );
                                  const who = res.member.username
                                    ? `@${res.member.username}`
                                    : res.member.display_name || res.member.email;
                                  setInviteNotice(`Invitation & email re-sent to ${who}.`);
                                } catch (err) {
                                  setInviteError((err as Error).message || "Could not resend invite.");
                                } finally {
                                  setMemberActionBusyId(null);
                                }
                              }}
                            >
                              {invStatus === "declined" ? "Re-invite" : "Resend"}
                            </BuiButton>
                          ) : null}

                          {isOwner && m.role !== "owner" ? (
                            <BuiButton
                              type="button"
                              variant="ghost"
                              size="xs"
                              disabled={rowBusy}
                              onClick={async () => {
                                if (!projectId) return;
                                setMemberActionBusyId(m.user_id);
                                setInviteError(null);
                                try {
                                  await api(`/workspace/projects/${projectId}/members/${m.user_id}`, {
                                    method: "DELETE",
                                  });
                                  setMembers((prev) => prev.filter((x) => x.user_id !== m.user_id));
                                } catch (err) {
                                  setInviteError((err as Error).message || "Could not remove member.");
                                } finally {
                                  setMemberActionBusyId(null);
                                }
                              }}
                            >
                              Remove
                            </BuiButton>
                          ) : null}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>

              {/* Suppression Approval Queue */}
              <div className="flex flex-col gap-3 p-4">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="m-0 text-body-semibold text-text-primary">Suppression Approval Queue</h3>
                    <p className="m-0 text-caption-1-regular text-text-tertiary">
                      Review risk-acceptance and suppression requests.
                    </p>
                  </div>
                  {pendingApprovals > 0 && (
                    <Chip variant="caption" color="orange">
                      {pendingApprovals} pending
                    </Chip>
                  )}
                </div>

                {suppressionError ? (
                  <p className="notice error !m-0" role="alert">
                    {suppressionError}
                  </p>
                ) : null}

                {suppressions.length === 0 ? (
                  <p className="m-0 py-6 text-center text-body-2-regular text-text-tertiary">
                    No suppressions or risk-acceptance requests yet.
                  </p>
                ) : (
                  <ul className="m-0 list-none divide-y divide-separator-border border-t border-separator-border p-0">
                    {suppressions.map((s) => (
                      <li key={s.id} className="py-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <code className="font-mono text-caption-1-medium text-text-primary">
                                {s.fingerprint.slice(0, 12)}
                              </code>
                              <Chip
                                variant="caption"
                                color={s.status === "pending_approval" ? "orange" : s.status === "approved" ? "lime" : "neutral"}
                              >
                                {s.status.replace(/_/g, " ")}
                              </Chip>
                            </div>
                            <p className="m-0 mt-0.5 text-caption-1-regular text-text-secondary">
                              {s.justification || s.reason || "No justification provided"}
                            </p>
                          </div>
                          {s.status === "pending_approval" && canApproveSuppressions ? (
                            <div className="flex items-center gap-1.5">
                              <BuiButton
                                type="button"
                                variant="primary"
                                size="xs"
                                onClick={async () => {
                                  setSuppressionError(null);
                                  try {
                                    const res = await api<{ suppression: FindingSuppressionItem }>(
                                      `/workspace/projects/${projectId}/suppressions/${s.id}/review`,
                                      {
                                        method: "POST",
                                        body: JSON.stringify({ decision: "approved", expires_in_days: 90 }),
                                      },
                                    );
                                    setSuppressions((prev) => prev.map((x) => (x.id === s.id ? res.suppression : x)));
                                  } catch (err) {
                                    setSuppressionError((err as Error).message || "Could not approve suppression.");
                                  }
                                }}
                              >
                                Approve (90d)
                              </BuiButton>
                              <BuiButton
                                type="button"
                                variant="ghost"
                                size="xs"
                                onClick={async () => {
                                  setSuppressionError(null);
                                  try {
                                    const res = await api<{ suppression: FindingSuppressionItem }>(
                                      `/workspace/projects/${projectId}/suppressions/${s.id}/review`,
                                      {
                                        method: "POST",
                                        body: JSON.stringify({ decision: "rejected" }),
                                      },
                                    );
                                    setSuppressions((prev) => prev.map((x) => (x.id === s.id ? res.suppression : x)));
                                  } catch (err) {
                                    setSuppressionError((err as Error).message || "Could not reject suppression.");
                                  }
                                }}
                              >
                                Reject
                              </BuiButton>
                            </div>
                          ) : null}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </section>

        {saveConfirmOpen
          ? createPortal(
              <div className="modal-root" role="presentation">
                <button
                  type="button"
                  className="modal-backdrop"
                  aria-label="Close confirmation dialog"
                  onClick={() => setSaveConfirmOpen(false)}
                />
                <div className="modal-panel !max-w-[520px]" role="dialog" aria-modal="true" aria-labelledby="save-options-title">
                  <div className="modal-head">
                    <div>
                      <p className="modal-kicker">Project options</p>
                      <h2 id="save-options-title">Confirm option changes?</h2>
                    </div>
                    <button
                      type="button"
                      className="modal-close"
                      aria-label="Close"
                      onClick={() => setSaveConfirmOpen(false)}
                    >
                      <RiCloseLine className="size-4" aria-hidden />
                    </button>
                  </div>
                  <div className="flex flex-col gap-3 py-2">
                    {pendingChanges.length === 0 ? (
                      <p className="m-0 rounded-lg border border-separator-border bg-background-secondary-default px-3 py-2.5 text-body-2-regular text-text-secondary">
                        No fields differ from your current saved configuration. Saving will re-apply these project defaults.
                      </p>
                    ) : (
                      <div className="divide-y divide-separator-border rounded-xl border border-separator-border bg-background-secondary-default/40">
                        {pendingChanges.map((diff) => (
                          <div
                            key={diff.label}
                            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-body-2-regular"
                          >
                            <span className="font-medium text-text-primary">{diff.label}</span>
                            <span className="inline-flex flex-wrap items-center gap-1.5 text-caption-1-medium">
                              <span className="rounded bg-background-tertiary-default px-1.5 py-0.5 text-text-tertiary line-through">
                                {diff.from}
                              </span>
                              <RiArrowRightLine className="size-3.5 text-accent-500" aria-hidden />
                              <span className="rounded bg-status-blue-background px-1.5 py-0.5 text-status-blue-text">
                                {diff.to}
                              </span>
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                    <p className="m-0 text-caption-1-regular text-text-tertiary">
                      Active defaults: {formatDepth(securityLevel)} depth · {formatScope(scanScope)} · {formatMode(scanMode)} · {activeEnginesList.length}/{ALL_ENGINE_CATALOG.length} modules.
                    </p>
                  </div>
                  <div className="modal-actions">
                    <BuiButton
                      type="button"
                      variant="secondary"
                      onClick={() => setSaveConfirmOpen(false)}
                      disabled={optionsBusy}
                    >
                      Cancel
                    </BuiButton>
                    <BuiButton
                      type="button"
                      variant="primary"
                      onClick={() => void saveOptions()}
                      disabled={optionsBusy}
                    >
                      {optionsBusy ? "Saving…" : "Confirm & save"}
                    </BuiButton>
                  </div>
                </div>
              </div>,
              document.body,
            )
          : null}

        {confirmOpen
          ? createPortal(
              <div className="modal-root" role="presentation">
                <button
                  type="button"
                  className="modal-backdrop"
                  aria-label="Close dialog"
                  onClick={() => setConfirmOpen(false)}
                />
                <div className="modal-panel" role="dialog" aria-modal="true" aria-labelledby="scan-confirm-title">
                  <div className="modal-head">
                    <div>
                      <p className="modal-kicker">Scan</p>
                      <h2 id="scan-confirm-title">Start this scan?</h2>
                    </div>
                    <button
                      type="button"
                      className="modal-close"
                      aria-label="Close"
                      onClick={() => setConfirmOpen(false)}
                    >
                      <RiCloseLine className="size-4" aria-hidden />
                    </button>
                  </div>
                  <div className="flex flex-col gap-3 py-1">
                    <p className="modal-copy !m-0">
                      Run {formatMode(scanMode)} ({scanScope === "changed" ? "changed files" : "full tree"} · {activeEnginesList.length} modules) on{" "}
                      <strong>{target.trim() || project.github_repo_full_name || "the project target"}</strong>.
                    </p>

                    <div className="flex flex-col gap-2 rounded-xl border border-separator-border bg-background-secondary-default/40 p-3">
                      <div className="grid grid-cols-2 gap-1 rounded-lg bg-background-secondary-default p-1">
                        {[
                          { id: "single" as const, label: "Single branch" },
                          { id: "multi" as const, label: "Multiple branches" },
                        ].map((mode) => (
                          <button
                            key={mode.id}
                            type="button"
                            onClick={() => setScanBranchStrategy(mode.id)}
                            className={cx(
                              "h-7 cursor-pointer rounded-md border text-caption-1-semibold transition-colors",
                              scanBranchStrategy === mode.id
                                ? "border-separator-border bg-background-primary-default text-text-primary shadow-xs"
                                : "border-transparent bg-transparent text-text-secondary",
                            )}
                          >
                            {mode.label}
                          </button>
                        ))}
                      </div>

                      {scanBranchStrategy === "single" ? (
                        <select
                          aria-label="Branch to scan"
                          value={scanRef || defaultBranch}
                          onChange={(e) => setScanRef(e.target.value)}
                          className={INPUT_CLS}
                        >
                          {availableBranchNames.map((bName) => (
                            <option key={`single:${bName}`} value={bName}>
                              {bName}{bName === defaultBranch ? " (default)" : ""}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <div className="flex flex-col gap-2">
                          <div className="flex flex-wrap gap-1.5">
                            {Array.from(new Set([...availableBranchNames, ...multiBranchSelection])).map((bName) => {
                              const picked = multiBranchSelection.includes(bName);
                              return (
                                <button
                                  key={`pick:${bName}`}
                                  type="button"
                                  onClick={() =>
                                    setMultiBranchSelection((prev) =>
                                      prev.includes(bName)
                                        ? prev.filter((x) => x !== bName)
                                        : [...prev, bName],
                                    )
                                  }
                                  className={cx(
                                    "inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-full border px-2.5 font-mono text-[11px] transition-colors",
                                    picked
                                      ? "border-accent-500 bg-accent-500 text-white"
                                      : "border-border-button-default bg-background-primary-default text-text-secondary",
                                  )}
                                >
                                  {picked ? <RiCheckLine className="size-3" aria-hidden /> : null}
                                  <span>{bName}</span>
                                </button>
                              );
                            })}
                          </div>
                          <div className="flex gap-1.5">
                            <input
                              type="text"
                              value={customMultiBranch}
                              onChange={(e) => setCustomMultiBranch(e.target.value)}
                              placeholder="Add branch name (e.g. staging)"
                              className="h-8 flex-1 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 font-mono text-caption-1-regular text-text-primary outline-none"
                            />
                            <BuiButton
                              type="button"
                              variant="secondary"
                              size="small"
                              onClick={() => {
                                const cleaned = customMultiBranch.trim();
                                if (!cleaned) return;
                                setMultiBranchSelection((prev) =>
                                  prev.includes(cleaned) ? prev : [...prev, cleaned],
                                );
                                setCustomMultiBranch("");
                              }}
                            >
                              Add branch
                            </BuiButton>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                  <div className="modal-actions">
                    <BuiButton
                      type="button"
                      variant="secondary"
                      onClick={() => setConfirmOpen(false)}
                      disabled={busy}
                    >
                      Cancel
                    </BuiButton>
                    <BuiButton
                      type="button"
                      variant="primary"
                      onClick={() => void startScan()}
                      disabled={
                        busy ||
                        (scanBranchStrategy === "multi" && multiBranchSelection.length === 0)
                      }
                    >
                      {busy
                        ? "Starting…"
                        : scanBranchStrategy === "multi"
                          ? `Scan ${multiBranchSelection.length} branch${multiBranchSelection.length === 1 ? "" : "es"}`
                          : "Confirm scan"}
                    </BuiButton>
                  </div>
                </div>
              </div>,
              document.body,
            )
          : null}
      </div>
    </main>
  );
}
