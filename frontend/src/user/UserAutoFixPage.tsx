import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import {
  RiCheckDoubleLine,
  RiCheckLine,
  RiExternalLinkLine,
  RiGitBranchLine,
  RiGitPullRequestLine,
  RiPlayLine,
  RiRefreshLine,
  RiRobot2Line,
  RiShieldCheckLine,
  RiTerminalLine,
} from "@remixicon/react";
import { cx } from "@/utils/cx";
import { LoadingMark } from "../components/LoadingMark";
import { BuiButton, BuiButtonLink } from "../components/boardui/Button";
import { Chip, Counter, StatusDot, type ChipColor } from "../components/boardui/Chip";
import {
  BuiPageHeader,
  BuiSearchPill,
  BuiStatRow,
  BuiTableCard,
  type BuiStatItem,
} from "../components/boardui/MarketingWidgets";
import { BuiSwitch } from "../components/boardui/Switch";
import { api } from "../lib/api";
import { formatLocalDateTime } from "../lib/time";
import { useWorkspaceWs } from "../lib/useWorkspaceWs";
import type {
  AutofixJob,
  AutofixRunResult,
  AutofixStatusResponse,
  ProjectAutofixPolicy,
} from "../lib/workspace";

type ShellContext = { onOpenMobileNav?: () => void };
type JobFilter = "all" | "opened" | "merged" | "closed" | "failed";

const EDITABLE_POLICY_KEYS = [
  "enabled",
  "auto_open_pr_on_scan",
  "batch_manifest_prs",
  "min_severity",
  "max_prs_per_scan",
  "include_sca",
  "include_sast",
  "include_iac",
  "pr_commands_enabled",
] as const;

function isPolicyDirty(orig: ProjectAutofixPolicy, draft?: ProjectAutofixPolicy): boolean {
  if (!draft) return false;
  return EDITABLE_POLICY_KEYS.some((key) => orig[key] !== draft[key]);
}

function canEditPolicy(role?: string | null): boolean {
  if (!role) return true;
  return role.toLowerCase() === "owner";
}

function canRunBot(role?: string | null): boolean {
  if (!role) return true;
  return ["owner", "security_lead"].includes(role.toLowerCase());
}

function jobStatusMeta(status: string): { label: string; color: ChipColor } {
  const s = (status || "").toLowerCase();
  if (s === "merged") return { label: "Merged", color: "lime" };
  if (s === "opened") return { label: "Open PR", color: "blue" };
  if (s === "reused") return { label: "Existing PR", color: "cyan" };
  if (s === "closed") return { label: "Closed", color: "neutral" };
  if (s === "failed") return { label: "Failed", color: "rose" };
  return { label: status || "Unknown", color: "soft" };
}

function triggerLabel(source: string): string {
  switch ((source || "").toLowerCase()) {
    case "post_scan":
      return "Auto after scan";
    case "pr_command":
      return "PR /veritas command";
    case "single_fix_pr":
      return "Report Fix PR";
    case "manual":
      return "Manual run";
    default:
      return source || "Bot run";
  }
}

function actorModeLabel(mode: string): string {
  return mode === "github_app_bot" ? "GitHub App [bot]" : "Bot OAuth Identity";
}

/** Dedicated AutoFix Bot management and PR ledger page (`/user/autofix`). */
export function UserAutoFixPage() {
  const outlet = useOutletContext<ShellContext>();
  const [data, setData] = useState<AutofixStatusResponse | null>(null);
  const [drafts, setDrafts] = useState<Record<string, ProjectAutofixPolicy>>({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [runResults, setRunResults] = useState<Record<string, AutofixRunResult>>({});
  const [jobFilter, setJobFilter] = useState<JobFilter>("all");
  const [query, setQuery] = useState("");

  const loadStatus = useCallback(async (silent = false) => {
    if (silent) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    try {
      const res = await api<AutofixStatusResponse>("/workspace/autofix/status");
      setData(res);
      setDrafts((prev) => {
        const next: Record<string, ProjectAutofixPolicy> = {};
        for (const p of res.policies) {
          const existing = prev[p.project_id];
          next[p.project_id] = existing && isPolicyDirty(p, existing) ? existing : p;
        }
        return next;
      });
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load AutoFix Bot status.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  useWorkspaceWs(true, (scan) => {
    if (scan.status === "completed" || scan.status === "failed") {
      void loadStatus(true);
    }
  });

  function updateDraft(projectId: string, patch: Partial<ProjectAutofixPolicy>) {
    setDrafts((prev) => {
      const base = prev[projectId] || data?.policies.find((p) => p.project_id === projectId);
      if (!base) return prev;
      return {
        ...prev,
        [projectId]: { ...base, ...patch },
      };
    });
  }

  async function savePolicy(projectId: string) {
    const draft = drafts[projectId];
    if (!draft) return;
    setSavingId(projectId);
    setError(null);
    setNotice(null);
    try {
      const res = await api<{ policy: ProjectAutofixPolicy }>(`/workspace/projects/${projectId}/autofix`, {
        method: "PATCH",
        body: JSON.stringify({
          enabled: draft.enabled,
          auto_open_pr_on_scan: draft.auto_open_pr_on_scan,
          batch_manifest_prs: draft.batch_manifest_prs,
          min_severity: draft.min_severity,
          max_prs_per_scan: draft.max_prs_per_scan,
          include_sca: draft.include_sca,
          include_sast: draft.include_sast,
          include_iac: draft.include_iac,
          pr_commands_enabled: draft.pr_commands_enabled,
        }),
      });
      setData((prev) =>
        prev
          ? {
              ...prev,
              policies: prev.policies.map((p) => (p.project_id === projectId ? res.policy : p)),
            }
          : prev,
      );
      setDrafts((prev) => ({ ...prev, [projectId]: res.policy }));
      setNotice(`Saved AutoFix Bot policy for ${draft.project_name || draft.github_repo_full_name || "repository"}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update AutoFix Bot policy.");
    } finally {
      setSavingId(null);
    }
  }

  async function runBotForProject(projectId: string) {
    const draft = drafts[projectId] || data?.policies.find((p) => p.project_id === projectId);
    setRunningId(projectId);
    setError(null);
    setNotice(null);
    try {
      const res = await api<AutofixRunResult>(`/workspace/projects/${projectId}/autofix/run`, {
        method: "POST",
        body: JSON.stringify({
          min_severity: draft?.min_severity || "high",
          max_prs: draft?.max_prs_per_scan || 5,
        }),
      });
      setRunResults((prev) => ({ ...prev, [projectId]: res }));
      const label = draft?.project_name || draft?.github_repo_full_name || "repository";
      setNotice(
        `AutoFix Bot finished for ${label}: ${res.prs_opened} opened, ${res.prs_reused} reused, ${res.patched_findings_count} findings patched.`,
      );
      await loadStatus(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "AutoFix Bot run failed.");
    } finally {
      setRunningId(null);
    }
  }

  const statItems: BuiStatItem[] = useMemo(() => {
    const totals = data?.bot.totals ?? { jobs: 0, open_prs: 0, merged_prs: 0, patched_findings: 0 };
    return [
      {
        label: "Bot Runs",
        value: totals.jobs,
        icon: RiRobot2Line,
        subtitle: `${data?.policies.filter((p) => p.enabled).length ?? 0} repos active`,
      },
      {
        label: "Open Fix PRs",
        value: totals.open_prs,
        icon: RiGitPullRequestLine,
        delta: totals.open_prs > 0 ? "Awaiting review" : undefined,
        deltaColor: "blue",
      },
      {
        label: "Merged PRs",
        value: totals.merged_prs,
        icon: RiCheckDoubleLine,
        delta: totals.merged_prs > 0 ? "Landed" : undefined,
        deltaColor: "lime",
      },
      {
        label: "Findings Patched",
        value: totals.patched_findings,
        icon: RiShieldCheckLine,
        deltaColor: "cyan",
        subtitle: "Consolidated + direct",
      },
    ];
  }, [data]);

  const jobCounts = useMemo(() => {
    const jobs = data?.jobs ?? [];
    return {
      all: jobs.length,
      opened: jobs.filter((j) => j.status === "opened" || j.status === "reused").length,
      merged: jobs.filter((j) => j.status === "merged").length,
      closed: jobs.filter((j) => j.status === "closed").length,
      failed: jobs.filter((j) => j.status === "failed").length,
    };
  }, [data]);

  const filteredJobs = useMemo(() => {
    const jobs = data?.jobs ?? [];
    const q = query.trim().toLowerCase();
    return jobs.filter((job) => {
      if (jobFilter === "opened" && job.status !== "opened" && job.status !== "reused") return false;
      if (jobFilter === "merged" && job.status !== "merged") return false;
      if (jobFilter === "closed" && job.status !== "closed") return false;
      if (jobFilter === "failed" && job.status !== "failed") return false;
      if (!q) return true;
      const hay = [
        job.project_name,
        job.target_file,
        job.branch_name,
        job.summary_text,
        job.status,
        job.trigger_source,
        job.pr_number ? `#${job.pr_number}` : "",
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [data, jobFilter, query]);

  if (loading && !data) {
    return (
      <main className="admin-main">
        <div className="flex min-h-[320px] items-center justify-center">
          <LoadingMark label="Loading AutoFix Bot console" />
        </div>
      </main>
    );
  }

  const bot = data?.bot;
  const policies = data?.policies ?? [];

  return (
    <main className="admin-main">
      <div className="flex w-full flex-col gap-5">
        <BuiPageHeader
          breadcrumbs={[{ label: "Overview", to: "/user/" }, { label: "AutoFix Bot" }]}
          title={
            <>
              <span>AutoFix Bot</span>
              <Chip color={bot?.github_app_configured ? "lime" : "purple"} variant="caption">
                {bot?.bot_name || "veritas-autofix[bot]"}
              </Chip>
            </>
          }
          subtitle="Autonomous remediation pull requests, consolidated manifest dependency upgrades, and GitHub PR slash commands."
          onOpenMobileNav={outlet?.onOpenMobileNav}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {bot?.github_app_configured && bot.install_url ? (
                <a
                  href={bot.install_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex h-8.5 items-center gap-1.5 rounded-lg border border-border-button-default bg-background-primary-default px-3 text-body-2-semibold text-text-primary no-underline shadow-2xs transition-colors hover:border-border-button-hover hover:bg-background-secondary-default"
                >
                  <span>Install GitHub App</span>
                  <RiExternalLinkLine className="size-3.5" aria-hidden />
                </a>
              ) : null}
              <BuiButton
                type="button"
                variant="secondary"
                leadingIcon={RiRefreshLine}
                disabled={refreshing}
                onClick={() => void loadStatus(true)}
              >
                {refreshing ? "Refreshing…" : "Refresh"}
              </BuiButton>
            </div>
          }
        />

        {error ? (
          <div className="notice error !m-0" role="alert">
            {error}
          </div>
        ) : null}

        {notice ? (
          <div className="notice success !m-0" role="status">
            {notice}
          </div>
        ) : null}

        <BuiStatRow items={statItems} />

        {/* Bot Identity & Capabilities Banner */}
        <section
          aria-labelledby="autofix-identity-title"
          className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default shadow-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-separator-border bg-background-secondary-default/55 px-4 py-3">
            <div className="flex items-center gap-3">
              <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border-button-default bg-background-primary-default text-accent-600 dark:text-accent-400">
                <RiRobot2Line className="size-4.5" aria-hidden />
              </span>
              <div>
                <h2 id="autofix-identity-title" className="m-0 text-body-semibold text-text-primary">
                  {bot?.bot_name || "veritas-autofix[bot]"}
                </h2>
                <p className="m-0 font-mono text-[11px] text-text-tertiary">
                  Commit author: {bot?.bot_name || "veritas-autofix[bot]"} &lt;
                  {bot?.bot_email || "autofix[bot]@veritas.trackifyapp.co.in"}&gt;
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <StatusDot
                tone={bot?.github_app_configured ? "green" : "indigo"}
                label={bot?.github_app_configured ? "Native GitHub App [bot]" : "OAuth Bot Identity Active"}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 divide-y divide-separator-border lg:grid-cols-3 lg:divide-x lg:divide-y-0">
            <div className="flex flex-col gap-1.5 px-4 py-3.5">
              <span className="text-caption-1-semibold tracking-[0.04em] text-text-tertiary uppercase">
                Batch Manifest Patching
              </span>
              <p className="m-0 text-body-2-regular text-text-secondary">
                Groups vulnerable dependency upgrades targeting the same{" "}
                <code className="font-mono text-[11px]">requirements*.txt</code> or{" "}
                <code className="font-mono text-[11px]">package.json</code> into one clean PR.
              </p>
            </div>
            <div className="flex flex-col gap-1.5 px-4 py-3.5">
              <div className="flex items-center gap-1.5 text-caption-1-semibold tracking-[0.04em] text-text-tertiary uppercase">
                <RiTerminalLine className="size-3.5" aria-hidden />
                <span>PR Comment Commands</span>
              </div>
              <p className="m-0 text-body-2-regular text-text-secondary">
                Maintainers can comment <code className="font-mono text-[11px]">/veritas fix</code>,{" "}
                <code className="font-mono text-[11px]">@veritas-autofix fix</code>, or{" "}
                <code className="font-mono text-[11px]">/veritas status</code> on pull requests.
              </p>
            </div>
            <div className="flex flex-col gap-1.5 px-4 py-3.5">
              <span className="text-caption-1-semibold tracking-[0.04em] text-text-tertiary uppercase">
                {bot?.github_app_configured ? "GitHub App Check Runs" : "Upgrade to GitHub App [bot]"}
              </span>
              <p className="m-0 text-body-2-regular text-text-secondary">
                {bot?.github_app_configured
                  ? `Connected via GitHub App (${bot.github_app_slug}). PRs are authored with native [bot] installation tokens and publish VERITAS Check Runs.`
                  : "Currently opening PRs immediately using repo owner OAuth + bot commit author and labels. Set GITHUB_APP_ID & GITHUB_APP_PRIVATE_KEY_PEM on the server to switch to native [bot] tokens."}
              </p>
            </div>
          </div>
        </section>

        {/* Repository AutoFix Policies */}
        <section aria-labelledby="autofix-policies-title" className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 id="autofix-policies-title" className="m-0 text-title-3 font-semibold text-text-primary">
                Repository Policies
              </h2>
              <p className="m-0 text-body-2-regular text-text-secondary">
                Configure per-project remediation thresholds, batching, and post-scan automation.
              </p>
            </div>
            <Counter color="neutral">{policies.length}</Counter>
          </div>

          {policies.length === 0 ? (
            <div className="flex flex-col items-start justify-between gap-3 rounded-xl border border-separator-border bg-background-primary-default p-5 sm:flex-row sm:items-center">
              <div>
                <p className="m-0 text-body-semibold text-text-primary">No GitHub repositories linked yet</p>
                <p className="m-0 text-body-2-regular text-text-secondary">
                  Create or connect a GitHub project first so AutoFix Bot can prepare remediation PRs.
                </p>
              </div>
              <BuiButtonLink variant="primary" to="/user/projects/new">
                Connect Repository
              </BuiButtonLink>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              {policies.map((orig) => {
                const draft = drafts[orig.project_id] || orig;
                const dirty = isPolicyDirty(orig, draft);
                const editable = canEditPolicy(orig.my_role);
                const runnable = canRunBot(orig.my_role);
                const saving = savingId === orig.project_id;
                const running = runningId === orig.project_id;
                const runSummary = runResults[orig.project_id];

                return (
                  <article
                    key={orig.project_id}
                    className="flex flex-col overflow-hidden rounded-xl border border-border-table bg-background-primary-default shadow-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border bg-background-secondary-default/45 px-4 py-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <Link
                            to={`/user/projects/${orig.project_id}`}
                            className="truncate text-body-semibold text-text-primary no-underline hover:underline"
                          >
                            {orig.project_name || orig.github_repo_full_name || orig.project_id}
                          </Link>
                          <Chip variant="caption" color={draft.enabled ? "lime" : "neutral"}>
                            {draft.enabled ? "Bot Enabled" : "Paused"}
                          </Chip>
                          {orig.my_role ? (
                            <Chip variant="caption" color="soft">
                              {orig.my_role}
                            </Chip>
                          ) : null}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-caption-1-regular text-text-tertiary">
                          <span className="truncate font-mono">{orig.github_repo_full_name || "GitHub repo"}</span>
                          {orig.github_default_branch ? (
                            <span className="inline-flex items-center gap-1 font-mono">
                              <RiGitBranchLine className="size-3" aria-hidden />
                              {orig.github_default_branch}
                            </span>
                          ) : null}
                          <span>Policy v{orig.version_seq}</span>
                        </div>
                      </div>
                      <BuiSwitch
                        checked={draft.enabled}
                        onChange={(next) => {
                          if (!editable) return;
                          updateDraft(orig.project_id, { enabled: next });
                        }}
                        ariaLabel={`Enable AutoFix Bot for ${orig.project_name || orig.project_id}`}
                      />
                    </div>

                    <div
                      className={cx(
                        "grid grid-cols-1 gap-2.5 px-4 py-3.5 sm:grid-cols-2",
                        !editable && "pointer-events-none opacity-65",
                      )}
                    >
                      <div className="flex items-center justify-between gap-3 rounded-lg border border-separator-border px-3 py-2">
                        <div className="min-w-0">
                          <span
                            id={`af-auto-${orig.project_id}`}
                            className="block text-body-2-semibold text-text-primary"
                          >
                            Auto-open after scan
                          </span>
                          <span className="text-caption-1-regular text-text-tertiary">
                            Run automatically when scans complete
                          </span>
                        </div>
                        <BuiSwitch
                          checked={draft.auto_open_pr_on_scan}
                          onChange={(next) => updateDraft(orig.project_id, { auto_open_pr_on_scan: next })}
                          ariaLabelledBy={`af-auto-${orig.project_id}`}
                        />
                      </div>

                      <div className="flex items-center justify-between gap-3 rounded-lg border border-separator-border px-3 py-2">
                        <div className="min-w-0">
                          <span
                            id={`af-batch-${orig.project_id}`}
                            className="block text-body-2-semibold text-text-primary"
                          >
                            Batch manifest PRs
                          </span>
                          <span className="text-caption-1-regular text-text-tertiary">
                            Combine CVEs in one lockfile/manifest PR
                          </span>
                        </div>
                        <BuiSwitch
                          checked={draft.batch_manifest_prs}
                          onChange={(next) => updateDraft(orig.project_id, { batch_manifest_prs: next })}
                          ariaLabelledBy={`af-batch-${orig.project_id}`}
                        />
                      </div>

                      <div className="flex items-center justify-between gap-3 rounded-lg border border-separator-border px-3 py-2">
                        <div className="min-w-0">
                          <span
                            id={`af-cmd-${orig.project_id}`}
                            className="block text-body-2-semibold text-text-primary"
                          >
                            PR slash commands
                          </span>
                          <span className="text-caption-1-regular text-text-tertiary">
                            Allow /veritas fix by maintainers
                          </span>
                        </div>
                        <BuiSwitch
                          checked={draft.pr_commands_enabled}
                          onChange={(next) => updateDraft(orig.project_id, { pr_commands_enabled: next })}
                          ariaLabelledBy={`af-cmd-${orig.project_id}`}
                        />
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-separator-border px-3 py-2">
                        <span className="mr-1 text-caption-1-medium text-text-tertiary">Layers:</span>
                        {(
                          [
                            ["include_sca", "SCA"],
                            ["include_sast", "SAST"],
                            ["include_iac", "IaC"],
                          ] as const
                        ).map(([field, label]) => {
                          const active = draft[field];
                          return (
                            <button
                              key={field}
                              type="button"
                              onClick={() => updateDraft(orig.project_id, { [field]: !active })}
                              className={cx(
                                "inline-flex h-6.5 cursor-pointer items-center gap-1 rounded-full border px-2 text-[11px] font-medium transition-colors",
                                active
                                  ? "border-accent-500 bg-accent-500 text-white"
                                  : "border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover",
                              )}
                            >
                              {active ? <RiCheckLine className="size-3" aria-hidden /> : null}
                              <span>{label}</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-separator-border bg-background-secondary-default/25 px-4 py-3">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <label className="flex items-center gap-1.5 text-caption-1-medium text-text-secondary">
                          <span>Min severity</span>
                          <select
                            value={draft.min_severity}
                            disabled={!editable}
                            onChange={(e) => updateDraft(orig.project_id, { min_severity: e.target.value })}
                            className="h-8 rounded-lg border border-border-button-default bg-background-primary-default px-2 text-body-2-medium text-text-primary outline-none disabled:opacity-50 focus:border-accent-500 focus:ring-2 focus:ring-border-focus-ring"
                          >
                            <option value="critical">Critical</option>
                            <option value="high">High+</option>
                            <option value="medium">Medium+</option>
                            <option value="low">All (Low+)</option>
                          </select>
                        </label>

                        <label className="flex items-center gap-1.5 text-caption-1-medium text-text-secondary">
                          <span>Max PRs</span>
                          <select
                            value={draft.max_prs_per_scan}
                            disabled={!editable}
                            onChange={(e) =>
                              updateDraft(orig.project_id, { max_prs_per_scan: Number(e.target.value) || 5 })
                            }
                            className="h-8 rounded-lg border border-border-button-default bg-background-primary-default px-2 text-body-2-medium text-text-primary outline-none disabled:opacity-50 focus:border-accent-500 focus:ring-2 focus:ring-border-focus-ring"
                          >
                            {[1, 2, 3, 5, 8, 10].map((n) => (
                              <option key={n} value={n}>
                                {n}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {editable ? (
                          <BuiButton
                            type="button"
                            variant="secondary"
                            size="small"
                            disabled={!dirty || saving}
                            onClick={() => void savePolicy(orig.project_id)}
                          >
                            {saving ? "Saving…" : dirty ? "Save Policy" : "Saved"}
                          </BuiButton>
                        ) : null}
                        <BuiButton
                          type="button"
                          variant="primary"
                          size="small"
                          leadingIcon={RiPlayLine}
                          disabled={!runnable || running || !orig.github_repo_full_name}
                          onClick={() => void runBotForProject(orig.project_id)}
                        >
                          {running ? "Running…" : "Run AutoFix Bot"}
                        </BuiButton>
                      </div>
                    </div>

                    {runSummary ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-separator-border bg-background-secondary-default/55 px-4 py-2 text-caption-1-medium text-text-secondary">
                        <span>
                          Last run: <strong>{runSummary.prs_opened}</strong> opened,{" "}
                          <strong>{runSummary.prs_reused}</strong> reused,{" "}
                          <strong>{runSummary.patched_findings_count}</strong> findings patched (
                          {runSummary.eligible_count} eligible).
                        </span>
                        {runSummary.prs_failed > 0 ? (
                          <Chip variant="caption" color="rose">
                            {runSummary.prs_failed} failed
                          </Chip>
                        ) : null}
                      </div>
                    ) : null}
                  </article>
                );
              })}
            </div>
          )}
        </section>

        {/* PR & Bot Activity Ledger */}
        <BuiTableCard
          kicker="Immutable PR Activity Ledger"
          totalLabel={`${filteredJobs.length} job${filteredJobs.length === 1 ? "" : "s"}`}
          controls={
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex flex-wrap items-center gap-1">
                {(
                  [
                    ["all", "All", jobCounts.all],
                    ["opened", "Open PRs", jobCounts.opened],
                    ["merged", "Merged", jobCounts.merged],
                    ["closed", "Closed", jobCounts.closed],
                    ["failed", "Failed", jobCounts.failed],
                  ] as const
                ).map(([key, label, count]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setJobFilter(key)}
                    className={cx(
                      "inline-flex h-7.5 cursor-pointer items-center gap-1.5 rounded-full border px-2.5 text-caption-1-medium transition-colors",
                      jobFilter === key
                        ? "border-accent-500 bg-accent-500 text-white"
                        : "border-border-button-default bg-background-secondary-default/60 text-text-secondary hover:border-border-button-hover hover:text-text-primary",
                    )}
                  >
                    <span>{label}</span>
                    <span className="opacity-80 tabular-nums">{count}</span>
                  </button>
                ))}
              </div>
              <BuiSearchPill
                value={query}
                onChange={setQuery}
                placeholder="Search repo, file, branch…"
                ariaLabel="Search AutoFix Bot jobs"
              />
            </div>
          }
        >
          {filteredJobs.length === 0 ? (
            <div className="px-4 py-10 text-center text-body-2-regular text-text-secondary">
              {data?.jobs.length
                ? "No AutoFix Bot activity matches your current filter."
                : "No AutoFix Bot PR runs recorded yet. Enable a policy or click Run AutoFix Bot on a repository above."}
            </div>
          ) : (
            <table className="w-full min-w-[760px] border-collapse text-left">
              <thead>
                <tr className="border-y border-separator-border bg-background-secondary-default/40 text-caption-1-semibold tracking-[0.04em] text-text-tertiary uppercase">
                  <th className="px-3.5 py-2.5">Repository</th>
                  <th className="px-3.5 py-2.5">Patch &amp; Trigger</th>
                  <th className="px-3.5 py-2.5">Pull Request</th>
                  <th className="px-3.5 py-2.5">Status</th>
                  <th className="px-3.5 py-2.5">Actor</th>
                  <th className="px-3.5 py-2.5">Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-separator-border/75 text-body-2-regular">
                {filteredJobs.map((job: AutofixJob) => {
                  const meta = jobStatusMeta(job.status);
                  return (
                    <tr key={job.id} className="transition-colors hover:bg-background-secondary-default/35">
                      <td className="px-3.5 py-3 align-top">
                        <div className="flex flex-col gap-0.5">
                          <Link
                            to={`/user/projects/${job.project_id}`}
                            className="font-semibold text-text-primary no-underline hover:underline"
                          >
                            {job.project_name || job.project_id}
                          </Link>
                          <span className="font-mono text-[11px] text-text-tertiary">
                            {job.branch_name || job.base_branch || "default"}
                          </span>
                        </div>
                      </td>
                      <td className="px-3.5 py-3 align-top">
                        <div className="flex flex-col gap-0.5">
                          <span className="font-mono text-[12px] text-text-primary">
                            {job.target_file || "Repository fix"}
                          </span>
                          <span className="text-caption-1-regular text-text-tertiary">
                            {job.mode === "batch_manifest" ? "Batch manifest" : "Single fix"} ·{" "}
                            {job.patch_count} finding{job.patch_count === 1 ? "" : "s"} ·{" "}
                            {triggerLabel(job.trigger_source)}
                          </span>
                          {job.error_message ? (
                            <span className="text-caption-1-regular text-text-error-primary">{job.error_message}</span>
                          ) : job.summary_text ? (
                            <span className="max-w-[340px] truncate text-caption-1-regular text-text-secondary">
                              {job.summary_text}
                            </span>
                          ) : null}
                        </div>
                      </td>
                      <td className="px-3.5 py-3 align-top">
                        {job.pr_url ? (
                          <a
                            href={job.pr_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 font-mono text-[12px] font-medium text-accent-600 no-underline hover:underline dark:text-accent-400"
                          >
                            <RiGitPullRequestLine className="size-3.5" aria-hidden />
                            <span>{job.pr_number ? `PR #${job.pr_number}` : "View PR"}</span>
                            <RiExternalLinkLine className="size-3" aria-hidden />
                          </a>
                        ) : (
                          <span className="text-caption-1-regular text-text-tertiary">—</span>
                        )}
                      </td>
                      <td className="px-3.5 py-3 align-top">
                        <Chip variant="caption" color={meta.color}>
                          {meta.label}
                        </Chip>
                      </td>
                      <td className="px-3.5 py-3 align-top">
                        <span className="text-caption-1-medium text-text-secondary">
                          {actorModeLabel(job.actor_mode)}
                        </span>
                      </td>
                      <td className="px-3.5 py-3 align-top whitespace-nowrap text-caption-1-regular text-text-tertiary">
                        {formatLocalDateTime(job.updated_at || job.created_at)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </BuiTableCard>
      </div>
    </main>
  );
}
