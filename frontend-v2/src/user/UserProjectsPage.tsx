import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type FormEvent,
} from "react";
import { useNavigate } from "react-router-dom";
import {
  RiAddLine,
  RiArrowRightSLine,
  RiArrowRightUpLine,
  RiDeleteBinLine,
  RiExternalLinkLine,
  RiFolderShield2Line,
  RiGitBranchLine,
  RiGitCommitLine,
  RiGithubFill,
  RiMore2Fill,
  RiPencilLine,
  RiRadarLine,
  RiShieldCheckLine,
} from "@remixicon/react";
import {
  ActionMenu,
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
  Spinner,
  StatusDot,
  Tabs,
  TextField,
  useToast,
  type KpiItem,
} from "@/design-system";
import { api } from "@/lib/api";
import { useDocumentTitle } from "@/lib/documentTitle";
import { relativeTime, shortCommit } from "@/lib/scanDisplay";
import { formatLocalDateTime } from "@/lib/time";
import { useWorkspaceWs } from "@/lib/useWorkspaceWs";
import type { PendingInviteItem, Project, Scan } from "@/lib/workspace";
import { cx } from "@/utils/cx";
import { ScanHistoryList } from "./ScanHistoryList";

type ProjectFilter = "all" | "auto" | "findings" | "unscanned";

function projectFindingsTone(scan: Scan): "critical" | "high" | "medium" {
  const bySev = scan.summary?.by_severity;
  if (scan.summary?.policy_failed) return "critical";
  if ((bySev?.critical ?? 0) > 0) return "critical";
  if ((bySev?.high ?? 0) > 0) return "high";
  return "medium";
}

function RenameProjectModal({
  project,
  onClose,
  onSaved,
}: {
  project: Project;
  onClose: () => void;
  onSaved: (updated: Project) => void;
}) {
  const { push } = useToast();
  const [name, setName] = useState(project.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError("Project name cannot be empty.");
      return;
    }
    if (trimmed === project.name) {
      onClose();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api<{ project: Project }>(`/workspace/projects/${project.id}`, {
        method: "PATCH",
        body: JSON.stringify({ name: trimmed }),
      });
      push(`Renamed project to "${res.project.name}"`, "success");
      onSaved(res.project);
    } catch (err) {
      setError((err as Error).message || "Could not rename project.");
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
      title="Rename project"
      subtitle="Update the display label across your security workspace."
      size="sm"
      footer={
        <>
          <Button type="button" variant="secondary" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="rename-project-form" variant="primary" loading={busy}>
            Save name
          </Button>
        </>
      }
    >
      <form id="rename-project-form" onSubmit={handleSubmit} className="flex flex-col gap-3">
        <TextField
          label="Project name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={80}
          disabled={busy}
          autoFocus
          placeholder="e.g. backend-api"
          error={error}
        />
      </form>
    </Modal>
  );
}

function DeleteProjectModal({
  project,
  onClose,
  onDeleted,
}: {
  project: Project;
  onClose: () => void;
  onDeleted: (projectId: string) => void;
}) {
  const { push } = useToast();
  const [confirmName, setConfirmName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const matches = confirmName.trim() === project.name;

  async function handleDelete(e: FormEvent) {
    e.preventDefault();
    if (!matches || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/workspace/projects/${project.id}`, { method: "DELETE" });
      push(`Deleted project "${project.name}"`, "info");
      onDeleted(project.id);
    } catch (err) {
      setError((err as Error).message || "Could not delete project.");
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
      title="Delete project"
      subtitle="This permanently removes scan history, findings, suppressions, and webhooks."
      badge={<Badge tone="critical">Irreversible action</Badge>}
      size="sm"
      footer={
        <>
          <Button type="button" variant="secondary" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="delete-project-form"
            variant="danger"
            disabled={!matches || busy}
            loading={busy}
          >
            Delete project
          </Button>
        </>
      }
    >
      <form id="delete-project-form" onSubmit={handleDelete} className="flex flex-col gap-3.5">
        <div className="rounded-[6px] border border-[var(--sev-crit-border)] bg-[var(--sev-crit-bg)] px-3.5 py-2.5 text-[13px] text-[var(--sev-crit-ink)]">
          Type <strong className="font-mono font-bold">{project.name}</strong> below to confirm
          permanent deletion.
        </div>
        <TextField
          label="Project name confirmation"
          value={confirmName}
          onChange={(e) => setConfirmName(e.target.value)}
          placeholder={project.name}
          disabled={busy}
          autoFocus
          error={error}
        />
      </form>
    </Modal>
  );
}

async function fetchWorkspaceData(): Promise<{
  projects: Project[];
  scans: Scan[];
  invites: PendingInviteItem[];
}> {
  const [projRes, scanRes, invRes] = await Promise.all([
    api<{ items: Project[] }>("/workspace/projects"),
    api<{ items: Scan[] }>("/workspace/scans?limit=40"),
    api<{ items: PendingInviteItem[] }>("/workspace/project-invites").catch(() => ({ items: [] })),
  ]);
  return {
    projects: projRes.items || [],
    scans: scanRes.items || [],
    invites: invRes.items || [],
  };
}

/** Projects directory, push auto-scan status & live scan timeline. */
export function UserProjectsPage() {
  useDocumentTitle("Projects · VERITAS");
  const navigate = useNavigate();
  const { push } = useToast();

  const [projects, setProjects] = useState<Project[]>([]);
  const [recentScans, setRecentScans] = useState<Scan[]>([]);
  const [pendingInvites, setPendingInvites] = useState<PendingInviteItem[]>([]);
  const [inviteBusyId, setInviteBusyId] = useState<string | null>(null);
  const [enteringScanIds, setEnteringScanIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<ProjectFilter>("all");
  const [renamingProject, setRenamingProject] = useState<Project | null>(null);
  const [deletingProject, setDeletingProject] = useState<Project | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await fetchWorkspaceData();
      setError(null);
      setProjects(data.projects);
      setRecentScans(data.scans);
      setPendingInvites(data.invites);
    } catch (err) {
      setError((err as Error).message || "Could not load workspace projects.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetchWorkspaceData()
      .then((data) => {
        if (cancelled) return;
        setError(null);
        setProjects(data.projects);
        setRecentScans(data.scans);
        setPendingInvites(data.invites);
      })
      .catch((err) => {
        if (cancelled) return;
        setError((err as Error).message || "Could not load workspace projects.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useWorkspaceWs(
    true,
    (updatedScan) => {
      setRecentScans((prev) => {
        const idx = prev.findIndex((s) => s.id === updatedScan.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = { ...next[idx], ...updatedScan };
          return next;
        }
        setEnteringScanIds((ids) => (ids.includes(updatedScan.id) ? ids : [...ids, updatedScan.id]));
        return [updatedScan, ...prev].slice(0, 40);
      });
    },
    undefined,
    (ev) => {
      if (ev.type === "project_members_updated") {
        void load();
      }
    },
  );

  async function handleInviteDecision(projectId: string, decision: "accepted" | "declined") {
    setInviteBusyId(projectId);
    setError(null);
    try {
      await api(`/workspace/projects/${projectId}/members/respond`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed"));
      push(decision === "accepted" ? "Project invitation accepted" : "Invitation declined", "success");
      await load();
    } catch (err) {
      setError((err as Error).message || "Could not submit invitation response.");
    } finally {
      setInviteBusyId(null);
    }
  }

  async function cancelScan(scanId: string) {
    try {
      await api(`/workspace/scans/${scanId}/cancel`, { method: "POST" });
      push("Scan cancellation requested", "info");
      await load();
    } catch (err) {
      setError((err as Error).message || "Could not request scan cancellation.");
    }
  }

  const latestByProject = useMemo(() => {
    const map = new Map<string, Scan>();
    for (const scan of recentScans) {
      if (!scan.project_id) continue;
      if (!map.has(scan.project_id)) {
        map.set(scan.project_id, scan);
      }
    }
    return map;
  }, [recentScans]);

  const metrics = useMemo(() => {
    let githubCount = 0;
    let autoCount = 0;
    let totalFindings = 0;
    let cleanRepos = 0;
    let criticalHighRepos = 0;
    let evaluatedRepos = 0;

    for (const p of projects) {
      if (p.github_repo_full_name) githubCount += 1;
      if (p.auto_scan_on_push) autoCount += 1;
      const latest = latestByProject.get(p.id);
      const count = latest?.summary?.findings_count;
      if (latest && latest.status !== "queued" && latest.status !== "running" && typeof count === "number") {
        evaluatedRepos += 1;
        totalFindings += count;
        if (count === 0) cleanRepos += 1;
        const bySev = latest.summary?.by_severity;
        if ((bySev?.critical ?? 0) > 0 || (bySev?.high ?? 0) > 0 || latest.summary?.policy_failed) {
          criticalHighRepos += 1;
        }
      }
    }

    const activeScans = recentScans.filter(
      (s) => s.status === "queued" || s.status === "running",
    ).length;

    return {
      githubCount,
      autoCount,
      totalFindings,
      cleanRepos,
      criticalHighRepos,
      evaluatedRepos,
      activeScans,
    };
  }, [projects, recentScans, latestByProject]);

  const statItems: KpiItem[] = useMemo(() => {
    const latestScan = recentScans[0];
    const latestWhen = latestScan ? relativeTime(latestScan.finished_at || latestScan.created_at) : "";
    return [
      {
        label: "Repositories",
        value: projects.length,
        icon: RiFolderShield2Line,
        delta: metrics.githubCount > 0 ? `${metrics.githubCount} GitHub` : "Manual",
        deltaTone: metrics.githubCount > 0 ? "low" : "neutral",
        subtitle: projects.length === 1 ? "1 workspace tracked" : `${projects.length} workspaces tracked`,
      },
      {
        label: "Push monitoring",
        value: metrics.autoCount,
        icon: RiGitBranchLine,
        delta: projects.length > 0 ? `${metrics.autoCount}/${projects.length} auto` : undefined,
        deltaTone: metrics.autoCount > 0 ? "success" : "neutral",
        subtitle: "Webhook auto-scan rules",
      },
      {
        label: "Latest findings",
        value: metrics.totalFindings,
        icon: RiShieldCheckLine,
        delta:
          metrics.evaluatedRepos === 0
            ? "Pending"
            : metrics.totalFindings === 0
              ? "All clean"
              : `${metrics.cleanRepos} clean`,
        deltaTone:
          metrics.evaluatedRepos === 0
            ? "neutral"
            : metrics.totalFindings === 0
              ? "success"
              : metrics.criticalHighRepos > 0
                ? "critical"
                : "medium",
        subtitle:
          metrics.evaluatedRepos > 0
            ? `Across ${metrics.evaluatedRepos} scanned ${metrics.evaluatedRepos === 1 ? "repo" : "repos"}`
            : "Run a scan to inspect",
      },
      {
        label: "Recent scans",
        value: recentScans.length,
        icon: RiRadarLine,
        delta: metrics.activeScans > 0 ? `${metrics.activeScans} active` : latestWhen || "Idle",
        deltaTone: metrics.activeScans > 0 ? "medium" : "neutral",
        subtitle: metrics.activeScans > 0 ? "Live scanner updates" : "Last 40 workspace runs",
      },
    ];
  }, [projects.length, recentScans, metrics]);

  const filterCounts = useMemo(() => {
    let auto = 0;
    let findings = 0;
    let unscanned = 0;
    for (const p of projects) {
      const latest = latestByProject.get(p.id);
      if (p.auto_scan_on_push) auto += 1;
      if (latest && (latest.summary?.findings_count ?? 0) > 0) findings += 1;
      if (!latest) unscanned += 1;
    }
    return { all: projects.length, auto, findings, unscanned };
  }, [projects, latestByProject]);

  const filteredProjects = useMemo(() => {
    const q = query.trim().toLowerCase();
    return projects.filter((project) => {
      const latest = latestByProject.get(project.id);
      if (filter === "auto" && !project.auto_scan_on_push) return false;
      if (filter === "findings" && !(latest && (latest.summary?.findings_count ?? 0) > 0)) {
        return false;
      }
      if (filter === "unscanned" && latest) return false;

      if (!q) return true;
      const haystack = [
        project.name,
        project.description || "",
        project.github_repo_full_name || "",
        project.auto_scan_branch || "",
        project.github_default_branch || "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [projects, query, filter, latestByProject]);

  return (
    <main className="flex w-full flex-1 flex-col gap-5 px-4 py-5 sm:px-6 lg:px-7">
      <PageHeader
        title="Projects"
        subtitle="Connected repositories, automated push triggers, and live scan posture."
        actions={
          <ButtonLink variant="primary" leadingIcon={RiAddLine} to="/user/projects/new">
            New project
          </ButtonLink>
        }
      />

      {error ? (
        <AlertBanner
          tone="error"
          title="Workspace sync error"
          action={
            <Button type="button" variant="secondary" size="xs" onClick={() => void load()}>
              Retry
            </Button>
          }
        >
          {error}
        </AlertBanner>
      ) : null}

      {loading ? (
        <PageLoader label="Loading projects…" />
      ) : (
        <>
          {pendingInvites.length > 0 ? (
            <Panel calibrated className="border-[var(--border-control)]">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge tone="ai">Invitations</Badge>
                  <h2 className="m-0 text-[14px] font-semibold text-[var(--text-primary)]">
                    Pending project invitation{pendingInvites.length === 1 ? "" : "s"} ({pendingInvites.length})
                  </h2>
                </div>
                <span className="text-[12px] text-[var(--text-muted)]">
                  Accept an invitation to unlock shared project findings and scans.
                </span>
              </div>
              <ul className="m-0 flex list-none flex-col divide-y divide-[var(--border-subtle)] p-0">
                {pendingInvites.map((inv) => {
                  const inviterLabel = inv.inviter?.username
                    ? `@${inv.inviter.username}`
                    : inv.inviter?.display_name || "Teammate";
                  return (
                    <li
                      key={inv.id}
                      className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-1 last:pb-1"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[14px] font-semibold text-[var(--text-primary)]">
                            {inv.project_name}
                          </span>
                          <Badge tone="ai" className="capitalize">
                            {inv.role.replace(/_/g, " ")}
                          </Badge>
                        </div>
                        <span className="mt-0.5 block text-[12px] text-[var(--text-muted)]">
                          Invited by {inviterLabel}
                          {inv.github_repo_full_name ? ` · ${inv.github_repo_full_name}` : ""}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <ButtonLink to={`/user/invites/${inv.project_id}`} variant="ghost" size="xs">
                          Details
                        </ButtonLink>
                        <ConfirmButton
                          size="xs"
                          variant="secondary"
                          confirmLabel="Confirm deny"
                          disabled={inviteBusyId === inv.project_id}
                          onConfirm={() => void handleInviteDecision(inv.project_id, "declined")}
                        >
                          Deny
                        </ConfirmButton>
                        <Button
                          type="button"
                          variant="primary"
                          size="xs"
                          loading={inviteBusyId === inv.project_id}
                          onClick={() => void handleInviteDecision(inv.project_id, "accepted")}
                        >
                          Accept invite
                        </Button>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </Panel>
          ) : null}

          {projects.length > 0 ? <KpiGrid items={statItems} /> : null}

          <DataTableCard
            kicker="Repositories"
            title={`${filteredProjects.length}${
              filteredProjects.length !== projects.length ? ` of ${projects.length}` : ""
            } ${projects.length === 1 ? "repository" : "repositories"}`}
            controls={
              projects.length > 0 ? (
                <div className="flex flex-wrap items-center gap-2">
                  <Tabs
                    size="sm"
                    ariaLabel="Filter repositories"
                    value={filter}
                    onChange={setFilter}
                    items={[
                      { id: "all", label: "All", count: filterCounts.all },
                      { id: "auto", label: "Auto-scan", count: filterCounts.auto },
                      { id: "findings", label: "Findings", count: filterCounts.findings },
                      { id: "unscanned", label: "Unscanned", count: filterCounts.unscanned },
                    ]}
                  />
                  <SearchField
                    value={query}
                    onChange={setQuery}
                    placeholder="Filter repos or branch…"
                    className="w-56"
                  />
                </div>
              ) : null
            }
          >
            {projects.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  icon={RiFolderShield2Line}
                  title="No repositories yet"
                  description="Connect a GitHub repository or create a target workspace to run SAST, secrets, dependency, and DAST checks."
                  action={
                    <ButtonLink variant="primary" leadingIcon={RiAddLine} to="/user/projects/new">
                      Create first project
                    </ButtonLink>
                  }
                />
              </div>
            ) : filteredProjects.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  icon={RiFolderShield2Line}
                  title="No repositories match your filters"
                  description="Adjust your search query or switch back to all repositories."
                  action={
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setQuery("");
                        setFilter("all");
                      }}
                    >
                      Clear filters
                    </Button>
                  }
                />
              </div>
            ) : (
              <table className="v-table">
                <thead>
                  <tr>
                    <th>Repository</th>
                    <th className="hidden md:table-cell">Latest commit</th>
                    <th>Security status</th>
                    <th className="hidden sm:table-cell">Activity</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredProjects.map((project) => {
                    const latest = latestByProject.get(project.id);
                    const sha = shortCommit(latest?.commit_short, latest?.commit_sha);
                    const scanning =
                      latest?.status === "queued" || latest?.status === "running";
                    const findingsCount = latest?.summary?.findings_count;
                    const autoBranch =
                      project.auto_scan_branch || project.github_default_branch || "main";
                    const activityIso =
                      latest?.finished_at || latest?.created_at || project.created_at;
                    const when = relativeTime(activityIso);
                    const exactTime = formatLocalDateTime(activityIso);
                    const percent = Math.max(
                      2,
                      Math.min(
                        100,
                        Number(latest?.progress?.percent ?? (latest?.status === "running" ? 15 : 4)),
                      ),
                    );

                    return (
                      <tr
                        key={project.id}
                        onClick={() => navigate(`/user/projects/${project.id}`)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            navigate(`/user/projects/${project.id}`);
                          }
                        }}
                        tabIndex={0}
                        className="cursor-pointer transition-colors hover:bg-[var(--bg-subtle)]/65 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[var(--focus-ring)]"
                      >
                        <td>
                          <div className="flex min-w-0 items-center gap-3">
                            <span
                              className={cx(
                                "flex size-8 shrink-0 items-center justify-center rounded-[6px] border bg-[var(--bg-subtle)] text-[var(--text-secondary)]",
                                scanning
                                  ? "border-[var(--focus-ring)] text-[var(--text-accent)]"
                                  : "border-[var(--border-subtle)]",
                              )}
                            >
                              {scanning ? (
                                <Spinner size="sm" />
                              ) : project.github_repo_full_name ? (
                                <RiGithubFill className="size-4" aria-hidden="true" />
                              ) : (
                                <RiFolderShield2Line className="size-4" aria-hidden="true" />
                              )}
                            </span>

                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="truncate text-[13.5px] font-semibold text-[var(--text-primary)]">
                                  {project.name}
                                </span>
                                {project.my_role && project.my_role !== "owner" ? (
                                  <span className="font-mono text-[11px] font-semibold capitalize text-[var(--badge-ai-ink)]">
                                    · {project.my_role.replace(/_/g, " ")}
                                  </span>
                                ) : null}
                                {project.auto_scan_on_push ? (
                                  <span className="font-mono text-[11px] font-medium text-[var(--status-ok-ink)]">
                                    · auto ({autoBranch})
                                  </span>
                                ) : null}
                              </div>

                              <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[12px] text-[var(--text-muted)]">
                                {project.github_repo_full_name ? (
                                  project.github_html_url ? (
                                    <a
                                      href={project.github_html_url}
                                      target="_blank"
                                      rel="noreferrer"
                                      onClick={(e) => e.stopPropagation()}
                                      className="inline-flex items-center gap-1 text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
                                    >
                                      <span className="max-w-[240px] truncate">
                                        {project.github_repo_full_name}
                                      </span>
                                      <RiExternalLinkLine className="size-3 shrink-0" aria-hidden="true" />
                                    </a>
                                  ) : (
                                    <span className="max-w-[240px] truncate text-[var(--text-secondary)]">
                                      {project.github_repo_full_name}
                                    </span>
                                  )
                                ) : (
                                  <span className="max-w-[260px] truncate">
                                    {project.description || "Manual target repository"}
                                  </span>
                                )}
                              </div>
                            </div>
                          </div>
                        </td>

                        <td className="hidden md:table-cell">
                          {sha ? (
                            <div
                              className="inline-flex items-center gap-1.5"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <span className="inline-flex items-center gap-1 font-mono text-[12px] font-medium text-[var(--text-secondary)]">
                                <RiGitCommitLine className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
                                {sha}
                              </span>
                              <CopyButton value={latest?.commit_sha || sha} label="SHA" />
                            </div>
                          ) : (
                            <span className="text-[var(--text-muted)]">—</span>
                          )}
                        </td>

                        <td>
                          {scanning ? (
                            <StatusDot tone="blue" pulse label={`Scanning · ${percent}%`} />
                          ) : latest?.status === "failed" ? (
                            <StatusDot tone="rose" label="Scan failed" />
                          ) : latest?.status === "cancelled" ? (
                            <StatusDot tone="neutral" label="Cancelled" />
                          ) : latest && findingsCount === 0 ? (
                            <span className="font-mono text-[12.5px] font-medium text-[var(--status-ok-ink)] tabular-nums">
                              0 findings
                            </span>
                          ) : latest && typeof findingsCount === "number" ? (
                            <span
                              className={cx(
                                "font-mono text-[12.5px] font-semibold tabular-nums",
                                projectFindingsTone(latest) === "critical"
                                  ? "text-[var(--sev-crit-ink)]"
                                  : projectFindingsTone(latest) === "high"
                                    ? "text-[var(--sev-high-ink)]"
                                    : "text-[var(--text-primary)]",
                              )}
                            >
                              {findingsCount} {findingsCount === 1 ? "finding" : "findings"}
                            </span>
                          ) : (
                            <StatusDot tone="neutral" label="Not scanned" />
                          )}
                        </td>

                        <td className="hidden sm:table-cell text-[12.5px] text-[var(--text-secondary)] tabular-nums">
                          {latest ? (
                            <span title={exactTime}>{when || exactTime}</span>
                          ) : (
                            <span className="text-[var(--text-muted)]" title={exactTime}>
                              {when ? `Added ${when}` : "Never scanned"}
                            </span>
                          )}
                        </td>

                        <td className="text-right" onClick={(e) => e.stopPropagation()}>
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <Button
                              type="button"
                              variant="secondary"
                              size="xs"
                              trailingIcon={RiArrowRightSLine}
                              className="hidden sm:inline-flex"
                              onClick={() => navigate(`/user/projects/${project.id}`)}
                            >
                              Open
                            </Button>
                            <ActionMenu
                              ariaLabel={`Actions for ${project.name}`}
                              trigger={
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="xs"
                                  iconOnly
                                  leadingIcon={RiMore2Fill}
                                  aria-label={`More actions for ${project.name}`}
                                />
                              }
                              items={[
                                { id: "open", label: "Open workspace", icon: RiArrowRightUpLine },
                                { id: "rename", label: "Rename project", icon: RiPencilLine },
                                { type: "separator", id: "sep" },
                                {
                                  id: "delete",
                                  label: "Delete project",
                                  icon: RiDeleteBinLine,
                                  tone: "danger",
                                },
                              ]}
                              onAction={(actionId) => {
                                if (actionId === "open") {
                                  navigate(`/user/projects/${project.id}`);
                                } else if (actionId === "rename") {
                                  setRenamingProject(project);
                                } else if (actionId === "delete") {
                                  setDeletingProject(project);
                                }
                              }}
                            />
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </DataTableCard>

          {recentScans.length > 0 ? (
            <ScanHistoryList
              scans={recentScans.slice(0, 12)}
              title="Recent scans"
              showProjectName
              enteringIds={enteringScanIds}
              onCancel={cancelScan}
              emptyTitle="No recent scans"
            />
          ) : null}
        </>
      )}

      {renamingProject ? (
        <RenameProjectModal
          project={renamingProject}
          onClose={() => setRenamingProject(null)}
          onSaved={(updated) => {
            setProjects((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
            setRecentScans((prev) =>
              prev.map((s) =>
                s.project_id === updated.id ? { ...s, project_name: updated.name } : s,
              ),
            );
            setRenamingProject(null);
          }}
        />
      ) : null}

      {deletingProject ? (
        <DeleteProjectModal
          project={deletingProject}
          onClose={() => setDeletingProject(null)}
          onDeleted={(projectId) => {
            setProjects((prev) => prev.filter((p) => p.id !== projectId));
            setRecentScans((prev) => prev.filter((s) => s.project_id !== projectId));
            setDeletingProject(null);
          }}
        />
      ) : null}
    </main>
  );
}
