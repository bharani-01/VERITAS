import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { Link, useNavigate, useOutletContext, useParams } from "react-router-dom";
import {
  RiArrowDownSLine,
  RiArrowRightLine,
  RiCheckLine,
  RiCloseLine,
  RiDeleteBinLine,
  RiEqualizerLine,
  RiGitBranchLine,
  RiNotification3Line,
  RiPlayFill,
  RiShieldCheckLine,
} from "@remixicon/react";
import { LoadingMark } from "../components/LoadingMark";
import { BuiButton } from "../components/boardui/Button";
import { Chip } from "../components/boardui/Chip";
import { BuiPageHeader } from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import { useWorkspaceWs } from "../lib/useWorkspaceWs";
import { useDocumentTitle } from "../lib/documentTitle";
import { cx } from "@/utils/cx";
import type {
  FindingSuppressionItem,
  GitRef,
  Project,
  ProjectMember,
  Scan,
} from "../lib/workspace";
import { ProjectSwitcher } from "./ProjectSwitcher";
import { ScanHistoryList } from "./ScanHistoryList";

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

/** Project-scoped scans — BoardUI options panel with Save confirmation. */
export function UserProjectDetailPage() {
  const outlet = useOutletContext<{ onOpenMobileNav?: () => void } | null>();
  const { projectId } = useParams();
  const navigate = useNavigate();
  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [enteringScanIds, setEnteringScanIds] = useState<string[]>([]);
  const [target, setTarget] = useState("");
  const [scanMode, setScanMode] = useState<"rules_only" | "rules_plus_ai">("rules_plus_ai");
  const [scanScope, setScanScope] = useState<"full" | "changed">("full");
  const [securityLevel, setSecurityLevel] = useState<"basic" | "standard" | "strict">("standard");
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
  const [saveConfirmOpen, setSaveConfirmOpen] = useState(false);
  const [autoScan, setAutoScan] = useState(false);
  const [autoBranch, setAutoBranch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ghNeedsReauth, setGhNeedsReauth] = useState(false);
  const [optionsBusy, setOptionsBusy] = useState(false);
  const [optionsSaved, setOptionsSaved] = useState(false);
  const [refsLoading, setRefsLoading] = useState(false);
  const [baseUrl, setBaseUrl] = useState("");
  const [requireSuppressionApproval, setRequireSuppressionApproval] = useState(false);
  const [slaCriticalDays, setSlaCriticalDays] = useState(7);
  const [slaHighDays, setSlaHighDays] = useState(14);
  const [savedSnapshot, setSavedSnapshot] = useState<OptionsSnapshot | null>(null);
  const [members, setMembers] = useState<ProjectMember[]>([]);
  const [suppressions, setSuppressions] = useState<FindingSuppressionItem[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"security_lead" | "developer" | "auditor">("developer");
  const [teamOpen, setTeamOpen] = useState(false);
  const knownScanIdsRef = useRef<Set<string>>(new Set());
  const initialScansLoadedRef = useRef(false);
  const enterTimersRef = useRef<number[]>([]);

  useDocumentTitle(project ? `${project.name} · Scans` : "Scans");

  function hydrateOptionsFromProject(p: Project) {
    const nextBaseUrl = p.base_url || "";
    const nextRequireApproval = Boolean((p as Record<string, unknown>).require_suppression_approval);
    const nextSlaCritical = Number((p as Record<string, unknown>).sla_critical_days ?? 7);
    const nextSlaHigh = Number((p as Record<string, unknown>).sla_high_days ?? 14);
    const nextNotifyEmail = p.notify_email_default != null ? !!p.notify_email_default : true;
    const nextNotifyInApp = p.notify_in_app_default != null ? !!p.notify_in_app_default : true;
    const nextAutoScan = !!p.auto_scan_on_push;
    const nextAutoBranch = p.auto_scan_branch || p.github_default_branch || "";
    const nextLevel: "basic" | "standard" | "strict" =
      p.security_level === "basic" || p.security_level === "strict" ? p.security_level : "standard";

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
    setSlaCriticalDays(nextSlaCritical);
    setSlaHighDays(nextSlaHigh);
    setNotifyEmail(nextNotifyEmail);
    setNotifyInApp(nextNotifyInApp);
    setAutoScan(nextAutoScan);
    setAutoBranch(nextAutoBranch);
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
    // Only hydrate editable options fields on initial load (or after save).
    // Background updates must not wipe in-progress edits.
    if (hydrateForm) {
      hydrateOptionsFromProject(proj.project);
    }
    api<{ items: ProjectMember[] }>(`/workspace/projects/${projectId}/members`)
      .then((m) => setMembers(m.items || []))
      .catch(() => {});
    api<{ items: FindingSuppressionItem[] }>(`/workspace/projects/${projectId}/suppressions`)
      .then((s) => setSuppressions(s.items || []))
      .catch(() => {});
  }

  useEffect(() => {
    initialScansLoadedRef.current = false;
    knownScanIdsRef.current = new Set();
    setEnteringScanIds([]);
    setScans([]);
    setProject(null);
    load({ hydrateForm: true }).catch((err: Error) => setError(err.message));
    return () => {
      enterTimersRef.current.forEach((t) => window.clearTimeout(t));
      enterTimersRef.current = [];
    };
  }, [projectId]);

  useWorkspaceWs(Boolean(projectId), (updatedScan) => {
    if (updatedScan.project_id !== projectId) return;
    setScans((prev) => {
      const exists = prev.some((s) => s.id === updatedScan.id);
      return exists ? prev.map((s) => (s.id === updatedScan.id ? updatedScan : s)) : [updatedScan, ...prev];
    });
    if (updatedScan.status === "completed" || updatedScan.status === "failed" || updatedScan.status === "cancelled") {
      load({ hydrateForm: false }).catch(() => undefined);
    }
  });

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
      savedSnapshot.slaCriticalDays !== slaCriticalDays ||
      savedSnapshot.slaHighDays !== slaHighDays
    ) {
      diffs.push({
        label: "Governance & SLA",
        from: `${savedSnapshot.requireSuppressionApproval ? "2-person approval" : "Standard"} · ${savedSnapshot.slaCriticalDays}d/${savedSnapshot.slaHighDays}d`,
        to: `${requireSuppressionApproval ? "2-person approval" : "Standard"} · ${slaCriticalDays}d/${slaHighDays}d`,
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
    slaCriticalDays,
    slaHighDays,
  ]);

  function resetUncommittedOptions() {
    if (project) hydrateOptionsFromProject(project);
    setOptionsSaved(false);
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
        code_review: scanMode === "rules_plus_ai",
      };
      if (target.trim()) body.target = target.trim();
      if (scanRef.trim()) body.ref = scanRef.trim();
      const res = await api<{ scan: Scan }>(`/workspace/projects/${projectId}/scans`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setTarget("");
      await load();
      navigate(`/user/projects/${projectId}/scans/${res.scan.id}`);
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

  function onAskScan(e: FormEvent) {
    e.preventDefault();
    if (!projectId || busy) return;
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
        base_url: baseUrl.trim() || null,
        require_suppression_approval: requireSuppressionApproval,
        sla_critical_days: slaCriticalDays,
        sla_high_days: slaHighDays,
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
          code_review: scanMode === "rules_plus_ai",
        },
      };
      if (project.github_repo_full_name) {
        patch.auto_scan_on_push = autoScan;
        patch.auto_scan_branch = autoBranch.trim() || project.github_default_branch || null;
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

  const autoBranchLabel = project.auto_scan_branch || project.github_default_branch || "default branch";
  const branchOptions = gitRefs.filter((r) => r.type === "branch" || !r.type);
  const defaultBranch = project.github_default_branch || "main";

  return (
    <main className="admin-main project-detail-page">
      <div className="projects-wrap">
        <BuiPageHeader
          breadcrumbs={[
            { label: "Projects", to: "/user/projects" },
            { label: project.name },
          ]}
          title={project.name}
          subtitle={
            <>
              {project.description || "Run security scans and review findings for this repository."}
              {project.github_repo_full_name ? (
                <>
                  {" "}
                  ·{" "}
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
                  {" "}
                  · Auto-scan on <code>{autoBranchLabel}</code>
                </>
              ) : null}
            </>
          }
          actions={<ProjectSwitcher current={project} compact menuAlign="right" />}
          onOpenMobileNav={outlet?.onOpenMobileNav}
        />

        {ghNeedsReauth ? (
          <div className="notice warning" role="status">
            Reconnect GitHub — authorization expired or missing repo scope.{" "}
            <Link to="/user/projects/new">Reconnect on New project</Link>
          </div>
        ) : null}

        {error ? (
          <div className="notice error" role="alert">
            {error}
          </div>
        ) : null}

        <section className="mb-3.5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-separator-border bg-background-secondary-default p-3.5 sm:px-4">
          <div className="flex min-w-0 flex-1 flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="m-0 text-headline-semibold text-text-primary">Launch security scan</h2>
              {optionsSaved && (
                <Chip variant="bold" color="lime">
                  Options saved
                </Chip>
              )}
              {pendingChanges.length > 0 && (
                <Chip variant="bold" color="yellow">
                  {pendingChanges.length} unsaved change{pendingChanges.length === 1 ? "" : "s"}
                </Chip>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Chip variant="caption" color="neutral">
                {formatDepth(securityLevel)}
              </Chip>
              <Chip variant="caption" color="blue">
                {formatMode(scanMode)}
              </Chip>
              <Chip variant="caption" color="neutral">
                {formatScope(scanScope)}
              </Chip>
              <Chip variant="caption" color="neutral">
                <span className="inline-flex items-center gap-1 font-mono">
                  <RiGitBranchLine className="size-3" aria-hidden />
                  {scanRef.trim() || defaultBranch}
                </span>
              </Chip>
              <Chip variant="caption" color="neutral">
                {activeEnginesList.length === ALL_ENGINE_CATALOG.length
                  ? `Full suite (${ALL_ENGINE_CATALOG.length} modules)`
                  : `${activeEnginesList.length}/${ALL_ENGINE_CATALOG.length} modules`}
              </Chip>
              {autoScan && (
                <Chip variant="caption" color="lime">
                  Auto-scan · {autoBranch || defaultBranch}
                </Chip>
              )}
              {failSeverity !== "off" && (
                <Chip variant="caption" color="orange">
                  Fail ≥ {failSeverity}
                </Chip>
              )}
            </div>
          </div>

          <form className="flex shrink-0 flex-wrap items-center gap-2" onSubmit={onAskScan}>
            <BuiButton
              type="button"
              variant="secondary"
              leadingIcon={RiEqualizerLine}
              aria-expanded={showOptions}
              onClick={() => setShowOptions((v) => !v)}
            >
              {showOptions ? "Hide options" : "Edit options"}
            </BuiButton>
            <BuiButton type="submit" variant="primary" leadingIcon={RiPlayFill} disabled={busy || ghNeedsReauth}>
              {busy ? "Starting…" : "Scan now"}
            </BuiButton>
          </form>
        </section>

        {showOptions ? (
          <section
            aria-label="Project and scan options"
            className="mb-4 overflow-hidden rounded-xl border border-separator-border bg-background-secondary-default shadow-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border px-4 py-3">
              <div className="flex flex-col gap-0.5">
                <h2 className="m-0 text-body-semibold text-text-primary">Scan &amp; project options</h2>
                <p className="m-0 text-caption-1-regular text-text-secondary">
                  Configure core scan defaults below, or expand advanced modules and policies.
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

            <div className="flex flex-col gap-3.5 p-4">
              {/* Primary / Important Options Grid */}
              <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
                {/* 1. Scan depth */}
                <div className="flex flex-col gap-2 rounded-xl border border-separator-border bg-background-primary-default p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-body-medium text-text-primary">Scan depth</span>
                    <span className="text-caption-1-regular text-text-tertiary">Rule pack coverage</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2" role="radiogroup" aria-label="Scan depth">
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
                            "flex cursor-pointer flex-col items-start gap-0.5 rounded-lg border px-2.5 py-2 text-start transition-all outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                            active
                              ? "border-accent-500 bg-accent-50/40 text-text-primary shadow-xs dark:bg-accent-950/25"
                              : "border-separator-border bg-background-secondary-default/55 text-text-secondary hover:border-border-button-hover hover:text-text-primary",
                          )}
                        >
                          <span className="text-body-medium text-text-primary">{opt.label}</span>
                          <span className="text-caption-1-regular text-text-tertiary">{opt.hint}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* 2. Scope */}
                <div className="flex flex-col gap-2 rounded-xl border border-separator-border bg-background-primary-default p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-body-medium text-text-primary">Scan scope</span>
                    <span className="text-caption-1-regular text-text-tertiary">Files analyzed</span>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Scan scope">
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
                            "flex cursor-pointer flex-col items-start gap-0.5 rounded-lg border px-2.5 py-2 text-start transition-all outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                            active
                              ? "border-accent-500 bg-accent-50/40 text-text-primary shadow-xs dark:bg-accent-950/25"
                              : "border-separator-border bg-background-secondary-default/55 text-text-secondary hover:border-border-button-hover hover:text-text-primary",
                          )}
                        >
                          <span className="text-body-medium text-text-primary">{opt.label}</span>
                          <span className="text-caption-1-regular text-text-tertiary">{opt.hint}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* 3. Branch or tag */}
                <div className="flex flex-col justify-between gap-2 rounded-xl border border-separator-border bg-background-primary-default p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="scan-ref-select" className="text-body-medium text-text-primary">
                      Branch or tag
                    </label>
                    <span className="text-caption-1-regular text-text-tertiary">Used for next scan</span>
                  </div>
                  <select
                    id="scan-ref-select"
                    value={scanRef || defaultBranch}
                    disabled={refsLoading}
                    onChange={(e) => setScanRef(e.target.value)}
                    className="h-9 w-full rounded-lg border border-border-button-default bg-background-secondary-default/50 px-2.5 text-body-medium text-text-primary outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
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
                <div className="flex flex-col justify-between gap-2 rounded-xl border border-separator-border bg-background-primary-default p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-body-medium text-text-primary">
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
                          "flex cursor-pointer items-center justify-between rounded-lg border px-2.5 py-2 text-body-2-medium transition-all",
                          ch.checked
                            ? "border-accent-500 bg-accent-50/40 text-text-primary dark:bg-accent-950/25"
                            : "border-separator-border bg-background-secondary-default/55 text-text-secondary hover:border-border-button-hover",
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

                {/* 5. Auto-scan on push */}
                {project.github_repo_full_name ? (
                  <div className="flex flex-col gap-2.5 rounded-xl border border-separator-border bg-background-primary-default p-3.5 lg:col-span-2">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-col gap-0.5">
                        <span className="text-body-medium text-text-primary">Auto-scan on push</span>
                        <span className="text-caption-1-regular text-text-tertiary">
                          Automatically trigger webhook scans when commits land on the watched branch.
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2.5">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={autoScan}
                          disabled={ghNeedsReauth}
                          onClick={() => setAutoScan((v) => !v)}
                          className={cx(
                            "inline-flex h-8 cursor-pointer items-center gap-2 rounded-lg border px-3 text-body-2-medium transition-all disabled:cursor-not-allowed disabled:opacity-50",
                            autoScan
                              ? "border-accent-500 bg-accent-50/40 text-text-primary dark:bg-accent-950/25"
                              : "border-separator-border bg-background-secondary-default/60 text-text-secondary hover:border-border-button-hover",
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
                          aria-label="Watched branch"
                          value={autoBranch || defaultBranch}
                          disabled={!autoScan || ghNeedsReauth || refsLoading}
                          onChange={(e) => setAutoBranch(e.target.value)}
                          className="h-8 min-w-[160px] rounded-lg border border-border-button-default bg-background-secondary-default/50 px-2.5 text-body-2-medium text-text-primary outline-none disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-border-focus-ring"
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
                  </div>
                ) : null}
              </div>

              {/* Hidden Tier 2: Collapsible Advanced options */}
              <div className="rounded-xl border border-separator-border bg-background-primary-default overflow-hidden">
                <button
                  type="button"
                  aria-expanded={showDeepAdvanced}
                  onClick={() => setShowDeepAdvanced((v) => !v)}
                  className="flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-start transition-colors hover:bg-background-primary-hover/60"
                >
                  <div className="flex flex-col gap-0.5">
                    <span className="text-body-medium text-text-primary">Advanced options</span>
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
                  <div className="flex flex-col gap-4 border-t border-separator-border p-3.5 sm:p-4">
                    {/* Scan mode */}
                    <div className="flex flex-col gap-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-body-medium text-text-primary">Scan mode</span>
                        <span className="text-caption-1-regular text-text-tertiary">
                          AI triage &amp; executive summary active by default
                        </span>
                      </div>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Scan mode">
                        {[
                          {
                            id: "rules_plus_ai" as const,
                            label: "Rules + AI",
                            hint: "Full security modules + AI code review & executive summary",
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
                                  ? "border-accent-500 bg-accent-50/40 text-text-primary shadow-xs dark:bg-accent-950/25"
                                  : "border-separator-border bg-background-secondary-default/55 text-text-secondary hover:border-border-button-hover hover:text-text-primary",
                              )}
                            >
                              <span className="text-body-medium text-text-primary">{m.label}</span>
                              <span className="text-caption-1-regular text-text-tertiary">{m.hint}</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Coverage modules */}
                    <div className="flex flex-col gap-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-body-medium text-text-primary">
                          Security coverage modules ({activeEnginesList.length}/{ALL_ENGINE_CATALOG.length})
                        </span>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setEngines(buildEnginesMap())}
                            className="cursor-pointer rounded-md border border-border-button-default bg-background-secondary-default px-2 py-0.5 text-caption-1-medium text-text-primary hover:bg-background-primary-hover"
                          >
                            Select all
                          </button>
                          <button
                            type="button"
                            onClick={() => setEngines(buildEnginesMap(CORE_ENGINE_KEYS))}
                            className="cursor-pointer rounded-md border border-border-button-default bg-background-secondary-default px-2 py-0.5 text-caption-1-medium text-text-secondary hover:text-text-primary"
                          >
                            Core only (3)
                          </button>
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
                                "flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-start transition-colors",
                                checked
                                  ? "border-accent-500/70 bg-accent-50/35 text-text-primary dark:bg-accent-950/20"
                                  : "border-separator-border bg-background-secondary-default/45 text-text-tertiary hover:border-border-button-hover hover:text-text-secondary",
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

                    {/* Excludes, Severity Gate, Target, DAST */}
                    <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">Severity gate policy</span>
                        <select
                          value={failSeverity}
                          onChange={(e) => setFailSeverity(e.target.value as typeof failSeverity)}
                          className="h-9 w-full rounded-lg border border-border-button-default bg-background-secondary-default/50 px-2.5 text-body-medium text-text-primary outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                        >
                          <option value="off">Off (always report)</option>
                          <option value="critical">Fail if ≥ critical</option>
                          <option value="high">Fail if ≥ high</option>
                          <option value="medium">Fail if ≥ medium</option>
                        </select>
                      </label>

                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">Target override (next scan)</span>
                        <input
                          value={target}
                          onChange={(e) => setTarget(e.target.value)}
                          placeholder={project.github_repo_full_name || "Optional path or URL"}
                          maxLength={512}
                          className="h-9 w-full rounded-lg border border-border-button-default bg-background-secondary-default/50 px-2.5 text-body-medium text-text-primary outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                        />
                      </label>

                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">Live Web Application URL (DAST Target)</span>
                        <input
                          type="url"
                          placeholder="https://app.example.com"
                          value={baseUrl}
                          onChange={(e) => setBaseUrl(e.target.value)}
                          className="h-9 w-full rounded-lg border border-border-button-default bg-background-secondary-default/50 px-2.5 text-body-medium text-text-primary outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                        />
                      </label>

                      <label className="flex flex-col gap-1.5">
                        <span className="text-body-2-medium text-text-primary">Path excludes (one per line)</span>
                        <textarea
                          rows={2}
                          value={pathExcludes}
                          onChange={(e) => setPathExcludes(e.target.value)}
                          placeholder={"node_modules/**\nvendor/**"}
                          className="w-full rounded-lg border border-border-button-default bg-background-secondary-default/50 px-2.5 py-1.5 font-mono text-caption-1-regular text-text-primary outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                        />
                      </label>
                    </div>

                    {/* Governance & SLA Policy */}
                    <div className="flex flex-col gap-2.5 rounded-lg border border-separator-border bg-background-secondary-default/45 p-3">
                      <span className="inline-flex items-center gap-1.5 text-body-2-semibold text-text-primary">
                        <RiShieldCheckLine className="size-4 text-accent-500" aria-hidden />
                        Governance &amp; SLA Policy
                      </span>
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 sm:items-end">
                        <label className="flex cursor-pointer items-center gap-2 text-body-2-regular text-text-primary">
                          <input
                            type="checkbox"
                            checked={requireSuppressionApproval}
                            onChange={(e) => setRequireSuppressionApproval(e.target.checked)}
                            className="size-4 accent-accent-600"
                          />
                          <span>Require two-person suppression approval</span>
                        </label>
                        <label className="flex flex-col gap-1">
                          <span className="text-caption-1-medium text-text-secondary">Critical SLA (days)</span>
                          <input
                            type="number"
                            min={1}
                            max={90}
                            value={slaCriticalDays}
                            onChange={(e) => setSlaCriticalDays(Number(e.target.value))}
                            className="h-8 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-medium text-text-primary outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                          />
                        </label>
                        <label className="flex flex-col gap-1">
                          <span className="text-caption-1-medium text-text-secondary">High SLA (days)</span>
                          <input
                            type="number"
                            min={1}
                            max={180}
                            value={slaHighDays}
                            onChange={(e) => setSlaHighDays(Number(e.target.value))}
                            className="h-8 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-medium text-text-primary outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                          />
                        </label>
                      </div>
                    </div>

                    {/* Danger zone */}
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-status-rose-background bg-status-rose-background/25 px-3 py-2.5">
                      <div className="flex flex-col">
                        <span className="text-body-2-semibold text-text-error-primary">Danger zone</span>
                        <span className="text-caption-1-regular text-text-secondary">
                          Permanently delete this project and its full scan history.
                        </span>
                      </div>
                      <button
                        type="button"
                        className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-border-error-default bg-background-primary-default px-3 text-body-2-medium text-text-error-primary hover:bg-background-tertiary-error"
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
                        <RiDeleteBinLine className="size-3.5" aria-hidden />
                        Delete project
                      </button>
                    </div>
                  </div>
                ) : null}
              </div>
            </div>

            {/* Footer Save / Cancel Bar */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-separator-border bg-background-primary-default/70 px-4 py-2.5">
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
                      <div className="flex flex-col gap-1.5 rounded-xl border border-separator-border bg-background-secondary-default p-2.5">
                        {pendingChanges.map((diff) => (
                          <div
                            key={diff.label}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-background-primary-default px-2.5 py-2 text-body-2-regular"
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
                  <p className="modal-copy">
                    Run {formatMode(scanMode)} ({scanScope === "changed" ? "changed files" : "full tree"} · {activeEnginesList.length} modules) on{" "}
                    <strong>{target.trim() || project.github_repo_full_name || "the project target"}</strong>
                    {scanRef.trim() ? (
                      <>
                        {" "}
                        at <strong>{scanRef.trim()}</strong>
                      </>
                    ) : null}
                    .
                  </p>
                  <div className="modal-actions">
                    <button
                      type="button"
                      className="btn ghost"
                      onClick={() => setConfirmOpen(false)}
                      disabled={busy}
                    >
                      Cancel
                    </button>
                    <button type="button" className="btn" onClick={() => void startScan()} disabled={busy}>
                      {busy ? "Starting…" : "Confirm scan"}
                    </button>
                  </div>
                </div>
              </div>,
              document.body,
            )
          : null}

        {/* Team Access & Suppression Governance */}
        <div className="my-4 rounded-2xl border border-border-table bg-background-secondary-default p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="m-0 text-body-semibold text-text-primary">Team Access &amp; Suppression Governance</h3>
              <span className="text-caption-1-regular text-text-secondary">
                {members.length} member(s) · {suppressions.filter((s) => s.status === "pending_approval").length} pending approval(s)
              </span>
            </div>
            <button type="button" className="btn ghost" onClick={() => setTeamOpen((v) => !v)}>
              {teamOpen ? "Hide governance" : "Manage team & approvals"}
            </button>
          </div>

          {teamOpen ? (
            <div className="mt-3 grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-xl bg-background-inner-default p-3.5 shadow-card border border-border-table/60">
                <h4 className="m-0 mb-2.5 text-body-medium text-text-primary">Project Members (RBAC)</h4>
                <div className="mb-2.5 flex flex-wrap gap-2">
                  <input
                    type="email"
                    placeholder="teammate@example.com"
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    className="flex-1 min-w-[160px]"
                  />
                  <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value as "security_lead" | "developer" | "auditor")}>
                    <option value="security_lead">Security Lead</option>
                    <option value="developer">Developer</option>
                    <option value="auditor">Auditor (Read-Only)</option>
                  </select>
                  <button
                    type="button"
                    className="btn"
                    onClick={async () => {
                      if (!inviteEmail.trim() || !projectId) return;
                      const res = await api<{ member: ProjectMember }>(`/workspace/projects/${projectId}/members`, {
                        method: "POST",
                        body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
                      });
                      setMembers((prev) => [...prev.filter((m) => m.user_id !== res.member.user_id), res.member]);
                      setInviteEmail("");
                    }}
                  >
                    Add
                  </button>
                </div>
                <ul className="m-0 list-none p-0 divide-y divide-border-table">
                  {members.map((m) => (
                    <li key={m.id} className="flex items-center justify-between py-2">
                      <span className="flex items-center gap-2">
                        <strong className="text-body-medium text-text-primary">{m.display_name || m.username || m.email}</strong>
                        <Chip variant="caption" color="neutral">{m.role}</Chip>
                      </span>
                      {m.role !== "owner" ? (
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={async () => {
                            await api(`/workspace/projects/${projectId}/members/${m.user_id}`, { method: "DELETE" });
                            setMembers((prev) => prev.filter((x) => x.user_id !== m.user_id));
                          }}
                        >
                          Remove
                        </button>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </div>

              <div className="rounded-xl bg-background-inner-default p-3.5 shadow-card border border-border-table/60">
                <h4 className="m-0 mb-2.5 text-body-medium text-text-primary">Suppression Approval Queue</h4>
                {suppressions.length === 0 ? (
                  <p className="muted small">No suppressions or risk-acceptance requests yet.</p>
                ) : (
                  <ul className="m-0 list-none p-0 divide-y divide-border-table">
                    {suppressions.map((s) => (
                      <li key={s.id} className="py-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <code>{s.fingerprint.slice(0, 12)}</code> ·{" "}
                            <Chip variant="caption" color={s.status === "pending_approval" ? "orange" : "neutral"}>
                              {s.status}
                            </Chip>
                            <div className="muted small">{s.justification || s.reason || "No justification provided"}</div>
                          </div>
                          {s.status === "pending_approval" ? (
                            <div className="flex gap-1.5">
                              <button
                                type="button"
                                className="btn"
                                onClick={async () => {
                                  const res = await api<{ suppression: FindingSuppressionItem }>(
                                    `/workspace/projects/${projectId}/suppressions/${s.id}/review`,
                                    {
                                      method: "POST",
                                      body: JSON.stringify({ decision: "approved", expires_in_days: 90 }),
                                    },
                                  );
                                  setSuppressions((prev) => prev.map((x) => (x.id === s.id ? res.suppression : x)));
                                }}
                              >
                                Approve (90d)
                              </button>
                              <button
                                type="button"
                                className="btn ghost"
                                onClick={async () => {
                                  const res = await api<{ suppression: FindingSuppressionItem }>(
                                    `/workspace/projects/${projectId}/suppressions/${s.id}/review`,
                                    {
                                      method: "POST",
                                      body: JSON.stringify({ decision: "rejected" }),
                                    },
                                  );
                                  setSuppressions((prev) => prev.map((x) => (x.id === s.id ? res.suppression : x)));
                                }}
                              >
                                Reject
                              </button>
                            </div>
                          ) : null}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          ) : null}
        </div>

        <ScanHistoryList
          scans={scans}
          projectId={projectId}
          enteringIds={enteringScanIds}
          onCancel={(id) => void cancelScan(id)}
        />
      </div>
    </main>
  );
}
