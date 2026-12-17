import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { createPortal } from "react-dom";
import { useNavigate, useOutletContext } from "react-router-dom";
import {
  RiAddLine,
  RiArrowRightSLine,
  RiArrowRightUpLine,
  RiCloseLine,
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
import { LoadingMark } from "../components/LoadingMark";
import { OrbitLoader } from "../components/OrbitLoader";
import { BuiButton, BuiButtonLink } from "../components/boardui/Button";
import { Chip, StatusDot } from "../components/boardui/Chip";
import {
  BuiPageHeader,
  BuiSearchPill,
  BuiStatRow,
  BuiTableCard,
  type BuiStatItem,
} from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import { useDocumentTitle } from "../lib/documentTitle";
import { relativeTime, shortCommit } from "../lib/scanDisplay";
import { formatLocalDateTime } from "../lib/time";
import { useWorkspaceWs } from "../lib/useWorkspaceWs";
import type { PendingInviteItem, Project, Scan } from "../lib/workspace";
import { cx } from "@/utils/cx";
import { ScanHistoryList } from "./ScanHistoryList";

type ProjectFilter = "all" | "auto" | "findings" | "unscanned";

const INPUT_CLS =
  "h-9 w-full rounded-lg border border-border-button-default bg-background-primary-default px-3 text-body-2-regular text-text-primary outline-none transition-colors placeholder:text-text-tertiary focus:border-accent-500 focus:ring-2 focus:ring-border-focus-ring disabled:opacity-50";

function projectFindingsColor(scan: Scan): "rose" | "orange" | "yellow" {
  const bySev = scan.summary?.by_severity;
  if (scan.summary?.policy_failed) return "rose";
  if ((bySev?.critical ?? 0) > 0) return "rose";
  if ((bySev?.high ?? 0) > 0) return "orange";
  return "yellow";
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
  const [name, setName] = useState(project.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    inputRef.current?.focus();
    inputRef.current?.select();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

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
      onSaved(res.project);
    } catch (err) {
      setError((err as Error).message || "Could not rename project.");
      setBusy(false);
    }
  }

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="rename-project-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="w-full max-w-md rounded-2xl border border-separator-border bg-background-primary-default p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="flex size-9 shrink-0 items-center justify-center rounded-xl border border-separator-border bg-background-secondary-default text-text-secondary">
              <RiPencilLine className="size-4" aria-hidden />
            </span>
            <div>
              <h2
                id="rename-project-title"
                className="m-0 text-body-semibold text-text-primary"
              >
                Rename project
              </h2>
              <p className="m-0 mt-0.5 text-caption-1-regular text-text-secondary">
                Update display label across your workspace.
              </p>
            </div>
          </div>
          <BuiButton
            type="button"
            variant="ghost"
            size="xs"
            iconOnly
            leadingIcon={RiCloseLine}
            disabled={busy}
            aria-label="Close modal"
            onClick={onClose}
          />
        </div>

        <form onSubmit={handleSubmit} className="mt-5 flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="rename-project-input"
              className="text-caption-1-semibold text-text-secondary"
            >
              Project name
            </label>
            <input
              ref={inputRef}
              id="rename-project-input"
              type="text"
              className={INPUT_CLS}
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              disabled={busy}
              placeholder="e.g. backend-api"
            />
          </div>

          {error && (
            <p className="m-0 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-caption-1-medium text-text-status-rose">
              {error}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <BuiButton type="button" variant="secondary" disabled={busy} onClick={onClose}>
              Cancel
            </BuiButton>
            <BuiButton type="submit" variant="primary" disabled={busy}>
              {busy ? "Saving…" : "Save name"}
            </BuiButton>
          </div>
        </form>
      </div>
    </div>,
    document.body,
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
  const [confirmName, setConfirmName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

  const matches = confirmName.trim() === project.name;

  async function handleDelete(e: FormEvent) {
    e.preventDefault();
    if (!matches || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/workspace/projects/${project.id}`, { method: "DELETE" });
      onDeleted(project.id);
    } catch (err) {
      setError((err as Error).message || "Could not delete project.");
      setBusy(false);
    }
  }

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-project-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="w-full max-w-md rounded-2xl border border-separator-border bg-background-primary-default p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="flex size-9 shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 text-text-status-rose">
              <RiDeleteBinLine className="size-4" aria-hidden />
            </span>
            <div>
              <h2
                id="delete-project-title"
                className="m-0 text-body-semibold text-text-primary"
              >
                Delete project
              </h2>
              <p className="m-0 mt-0.5 text-caption-1-regular text-text-secondary">
                This permanently removes scans, findings, and webhooks.
              </p>
            </div>
          </div>
          <BuiButton
            type="button"
            variant="ghost"
            size="xs"
            iconOnly
            leadingIcon={RiCloseLine}
            disabled={busy}
            aria-label="Close modal"
            onClick={onClose}
          />
        </div>

        <form onSubmit={handleDelete} className="mt-5 flex flex-col gap-4">
          <p className="m-0 rounded-xl border border-separator-border bg-background-secondary-default px-3.5 py-2.5 text-body-2-regular text-text-secondary">
            Type{" "}
            <strong className="font-semibold text-text-primary">{project.name}</strong>{" "}
            below to confirm permanent deletion.
          </p>

          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="delete-project-confirm"
              className="text-caption-1-semibold text-text-secondary"
            >
              Confirmation
            </label>
            <input
              id="delete-project-confirm"
              type="text"
              className={INPUT_CLS}
              value={confirmName}
              onChange={(e) => setConfirmName(e.target.value)}
              placeholder={project.name}
              disabled={busy}
              autoFocus
            />
          </div>

          {error && (
            <p className="m-0 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-caption-1-medium text-text-status-rose">
              {error}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <BuiButton type="button" variant="secondary" disabled={busy} onClick={onClose}>
              Cancel
            </BuiButton>
            <BuiButton type="submit" variant="danger" disabled={!matches || busy}>
              {busy ? "Deleting…" : "Delete project"}
            </BuiButton>
          </div>
        </form>
      </div>
    </div>,
    document.body,
  );
}

function ProjectRowMenu({
  project,
  onOpen,
  onRename,
  onDelete,
}: {
  project: Project;
  onOpen: () => void;
  onRename: () => void;
  onDelete: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number } | null>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;

    function updatePosition() {
      const rect = triggerRef.current?.getBoundingClientRect();
      if (!rect) return;
      const menuWidth = 196;
      const left = Math.max(12, Math.min(window.innerWidth - menuWidth - 12, rect.right - menuWidth));
      const top = Math.min(window.innerHeight - 160, rect.bottom + 6);
      setCoords({ top, left });
    }

    updatePosition();

    function handlePointerDown(e: MouseEvent) {
      const target = e.target as Node;
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) return;
      setOpen(false);
    }

    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }

    window.addEventListener("mousedown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("scroll", updatePosition, true);
    window.addEventListener("resize", updatePosition);
    return () => {
      window.removeEventListener("mousedown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("scroll", updatePosition, true);
      window.removeEventListener("resize", updatePosition);
    };
  }, [open]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        aria-label={`Actions for ${project.name}`}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        className="inline-flex size-8 cursor-pointer items-center justify-center rounded-lg border border-transparent bg-transparent text-text-secondary transition-colors hover:border-separator-border hover:bg-background-secondary-default hover:text-text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
      >
        <RiMore2Fill className="size-4" aria-hidden />
      </button>

      {open &&
        coords &&
        createPortal(
          <div
            ref={menuRef}
            role="menu"
            style={{ top: coords.top, left: coords.left }}
            onClick={(e) => e.stopPropagation()}
            className="fixed z-50 w-[196px] overflow-hidden rounded-xl border border-separator-border bg-background-primary-default p-1.5 shadow-xl"
          >
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setOpen(false);
                onOpen();
              }}
              className="flex w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-left text-body-2-medium text-text-primary transition-colors hover:bg-background-secondary-default"
            >
              <RiArrowRightUpLine className="size-4 text-text-tertiary" aria-hidden />
              <span>Open workspace</span>
            </button>
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setOpen(false);
                onRename();
              }}
              className="flex w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-left text-body-2-medium text-text-primary transition-colors hover:bg-background-secondary-default"
            >
              <RiPencilLine className="size-4 text-text-tertiary" aria-hidden />
              <span>Rename project</span>
            </button>
            <div className="my-1 h-px bg-separator-border" />
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setOpen(false);
                onDelete();
              }}
              className="flex w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-left text-body-2-medium text-text-status-rose transition-colors hover:bg-rose-500/10"
            >
              <RiDeleteBinLine className="size-4" aria-hidden />
              <span>Delete project</span>
            </button>
          </div>,
          document.body,
        )}
    </>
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

/** Projects directory & live scan timeline — BoardUI workspace layout. */
export function UserProjectsPage() {
  useDocumentTitle("Projects · VERITAS");
  const outlet = useOutletContext<{ onOpenMobileNav?: () => void } | null>();
  const navigate = useNavigate();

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

  const statItems: BuiStatItem[] = useMemo(() => {
    const latestScan = recentScans[0];
    const latestWhen = latestScan
      ? relativeTime(latestScan.finished_at || latestScan.created_at)
      : "";
    return [
      {
        label: "Repositories",
        value: projects.length,
        icon: RiFolderShield2Line,
        delta: metrics.githubCount > 0 ? `${metrics.githubCount} GitHub` : "Manual",
        deltaColor: metrics.githubCount > 0 ? "blue" : "neutral",
        subtitle: projects.length === 1 ? "1 workspace tracked" : `${projects.length} workspaces tracked`,
      },
      {
        label: "Push monitoring",
        value: metrics.autoCount,
        icon: RiGitBranchLine,
        delta:
          projects.length > 0
            ? `${metrics.autoCount}/${projects.length} auto`
            : undefined,
        deltaColor: metrics.autoCount > 0 ? "lime" : "neutral",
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
        deltaColor:
          metrics.evaluatedRepos === 0
            ? "neutral"
            : metrics.totalFindings === 0
              ? "lime"
              : metrics.criticalHighRepos > 0
                ? "rose"
                : "yellow",
        subtitle:
          metrics.evaluatedRepos > 0
            ? `Across ${metrics.evaluatedRepos} scanned ${metrics.evaluatedRepos === 1 ? "repo" : "repos"}`
            : "Run a scan to inspect",
      },
      {
        label: "Recent scans",
        value: recentScans.length,
        icon: RiRadarLine,
        delta:
          metrics.activeScans > 0
            ? `${metrics.activeScans} active`
            : latestWhen || "Idle",
        deltaColor: metrics.activeScans > 0 ? "yellow" : "neutral",
        subtitle:
          metrics.activeScans > 0
            ? "Live scanner updates"
            : "Last 40 workspace runs",
      },
    ];
  }, [projects.length, recentScans, metrics]);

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

  const filterTabs: Array<{ id: ProjectFilter; label: string }> = [
    { id: "all", label: "All" },
    { id: "auto", label: "Auto-scan" },
    { id: "findings", label: "Findings" },
    { id: "unscanned", label: "Unscanned" },
  ];

  return (
    <main className="admin-main">
      <div className="flex w-full flex-col gap-5">
        <BuiPageHeader
          title="Projects"
          subtitle="Connected repositories, automated push triggers, and latest scan posture."
          onOpenMobileNav={outlet?.onOpenMobileNav}
          actions={
            <BuiButtonLink variant="primary" leadingIcon={RiAddLine} to="/user/projects/new">
              New project
            </BuiButtonLink>
          }
        />

        {error && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3"
          >
            <p className="m-0 text-body-2-regular text-text-primary">{error}</p>
            <BuiButton type="button" variant="secondary" size="xs" onClick={() => void load()}>
              Retry
            </BuiButton>
          </div>
        )}

        {loading ? (
          <div className="flex min-h-[280px] items-center justify-center rounded-xl border border-border-table bg-background-primary-default p-8">
            <LoadingMark label="Loading projects" />
          </div>
        ) : (
          <>
            {pendingInvites.length > 0 ? (
              <section className="overflow-hidden rounded-xl border border-accent-500/35 bg-accent-50/35 dark:bg-accent-950/20">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border px-4 py-2.5">
                  <span className="text-body-2-semibold text-text-primary">
                    Pending project invitation{pendingInvites.length === 1 ? "" : "s"} ({pendingInvites.length})
                  </span>
                  <span className="text-caption-1-regular text-text-secondary">
                    Confirm an invitation to unlock workspace access.
                  </span>
                </div>
                <ul className="m-0 list-none divide-y divide-separator-border p-0">
                  {pendingInvites.map((inv) => {
                    const inviterLabel = inv.inviter?.username
                      ? `@${inv.inviter.username}`
                      : inv.inviter?.display_name || "Teammate";
                    return (
                      <li
                        key={inv.id}
                        className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-body-2-semibold text-text-primary">{inv.project_name}</span>
                            <Chip variant="caption" color="purple" className="capitalize">
                              {inv.role.replace(/_/g, " ")}
                            </Chip>
                          </div>
                          <span className="text-caption-1-regular text-text-secondary">
                            Invited by {inviterLabel}
                            {inv.github_repo_full_name ? ` · ${inv.github_repo_full_name}` : ""}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <BuiButtonLink to={`/user/invites/${inv.project_id}`} variant="ghost" size="xs">
                            Details
                          </BuiButtonLink>
                          <BuiButton
                            type="button"
                            variant="secondary"
                            size="xs"
                            disabled={inviteBusyId === inv.project_id}
                            onClick={() => void handleInviteDecision(inv.project_id, "declined")}
                          >
                            Deny
                          </BuiButton>
                          <BuiButton
                            type="button"
                            variant="primary"
                            size="xs"
                            disabled={inviteBusyId === inv.project_id}
                            onClick={() => void handleInviteDecision(inv.project_id, "accepted")}
                          >
                            {inviteBusyId === inv.project_id ? "Saving…" : "Confirm"}
                          </BuiButton>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </section>
            ) : null}

            {projects.length > 0 && <BuiStatRow items={statItems} />}

            <BuiTableCard
              kicker="Repositories"
              totalLabel={`${filteredProjects.length}${
                filteredProjects.length !== projects.length ? ` of ${projects.length}` : ""
              } ${projects.length === 1 ? "repository" : "repositories"}`}
              controls={
                projects.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <div
                      role="tablist"
                      aria-label="Filter repositories"
                      className="inline-flex items-center rounded-lg border border-separator-border bg-background-secondary-default p-0.5"
                    >
                      {filterTabs.map((tab) => {
                        const active = filter === tab.id;
                        return (
                          <button
                            key={tab.id}
                            type="button"
                            role="tab"
                            aria-selected={active}
                            onClick={() => setFilter(tab.id)}
                            className={cx(
                              "cursor-pointer rounded-md px-2.5 py-1 text-caption-1-medium transition-colors",
                              active
                                ? "bg-background-primary-default text-text-primary shadow-xs"
                                : "text-text-secondary hover:text-text-primary",
                            )}
                          >
                            {tab.label}
                          </button>
                        );
                      })}
                    </div>
                    <BuiSearchPill
                      value={query}
                      onChange={setQuery}
                      placeholder="Search repos or branches…"
                      className="h-8 min-w-[200px]"
                    />
                  </div>
                ) : undefined
              }
            >
              {!projects.length ? (
                <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
                  <span className="flex size-11 items-center justify-center rounded-xl border border-separator-border bg-background-secondary-default text-text-secondary">
                    <RiFolderShield2Line className="size-5" aria-hidden />
                  </span>
                  <div>
                    <p className="m-0 text-body-semibold text-text-primary">No projects yet</p>
                    <p className="m-0 mt-1 max-w-md text-body-2-regular text-text-secondary">
                      Connect a GitHub repository or create a target workspace to run SAST,
                      secrets, dependency, and DAST checks.
                    </p>
                  </div>
                  <BuiButtonLink
                    variant="primary"
                    leadingIcon={RiAddLine}
                    to="/user/projects/new"
                    className="mt-1"
                  >
                    Create first project
                  </BuiButtonLink>
                </div>
              ) : !filteredProjects.length ? (
                <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
                  <p className="m-0 text-body-semibold text-text-primary">
                    No repositories match your filters
                  </p>
                  <p className="m-0 max-w-md text-body-2-regular text-text-secondary">
                    Adjust your search query or switch back to all repositories.
                  </p>
                  <BuiButton
                    type="button"
                    variant="secondary"
                    size="small"
                    className="mt-2"
                    onClick={() => {
                      setQuery("");
                      setFilter("all");
                    }}
                  >
                    Clear filters
                  </BuiButton>
                </div>
              ) : (
                <div className="w-full overflow-x-auto">
                  <table className="bui-table">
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
                            Number(
                              latest?.progress?.percent ?? (latest?.status === "running" ? 15 : 4),
                            ),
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
                            className="cursor-pointer transition-colors hover:bg-background-secondary-default/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-border-focus-ring"
                          >
                            <td>
                              <div className="flex min-w-0 items-center gap-3">
                                <span
                                  className={cx(
                                    "flex size-8 shrink-0 items-center justify-center rounded-lg border bg-background-secondary-default text-text-secondary",
                                    scanning
                                      ? "border-accent-500/40 text-accent-500"
                                      : "border-separator-border",
                                  )}
                                >
                                  {scanning ? (
                                    <OrbitLoader size="sm" />
                                  ) : project.github_repo_full_name ? (
                                    <RiGithubFill className="size-4" aria-hidden />
                                  ) : (
                                    <RiFolderShield2Line className="size-4" aria-hidden />
                                  )}
                                </span>

                                <div className="min-w-0">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="truncate text-body-medium text-text-primary">
                                      {project.name}
                                    </span>
                                    {project.my_role && project.my_role !== "owner" ? (
                                      <Chip variant="caption" color="purple" className="capitalize">
                                        {project.my_role.replace(/_/g, " ")}
                                      </Chip>
                                    ) : null}
                                    {project.auto_scan_on_push && (
                                      <Chip variant="caption" color="lime">
                                        Auto · {autoBranch}
                                      </Chip>
                                    )}
                                  </div>

                                  <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-caption-1-regular text-text-tertiary">
                                    {project.github_repo_full_name ? (
                                      project.github_html_url ? (
                                        <a
                                          href={project.github_html_url}
                                          target="_blank"
                                          rel="noreferrer"
                                          onClick={(e) => e.stopPropagation()}
                                          className="inline-flex items-center gap-1 text-text-secondary no-underline transition-colors hover:text-text-primary"
                                        >
                                          <span className="truncate max-w-[240px]">
                                            {project.github_repo_full_name}
                                          </span>
                                          <RiExternalLinkLine className="size-3 shrink-0" aria-hidden />
                                        </a>
                                      ) : (
                                        <span className="truncate max-w-[240px] text-text-secondary">
                                          {project.github_repo_full_name}
                                        </span>
                                      )
                                    ) : (
                                      <span className="truncate max-w-[260px]">
                                        {project.description || "Manual target repository"}
                                      </span>
                                    )}
                                  </div>
                                </div>
                              </div>
                            </td>

                            <td className="hidden md:table-cell">
                              {sha ? (
                                <code className="inline-flex items-center gap-1 rounded-md border border-separator-border bg-background-secondary-default px-2 py-0.5 font-mono text-caption-1-medium text-text-secondary">
                                  <RiGitCommitLine className="size-3 text-text-tertiary" aria-hidden />
                                  {sha}
                                </code>
                              ) : (
                                <span className="text-text-tertiary">—</span>
                              )}
                            </td>

                            <td>
                              {scanning ? (
                                <span className="inline-flex items-center gap-1.5 text-caption-1-medium text-accent-500">
                                  <OrbitLoader size="sm" />
                                  Scanning · {percent}%
                                </span>
                              ) : latest?.status === "failed" ? (
                                <StatusDot tone="rose" label="scan failed" />
                              ) : latest?.status === "cancelled" ? (
                                <StatusDot tone="neutral" label="cancelled" />
                              ) : latest && findingsCount === 0 ? (
                                <Chip variant="caption" color="lime">
                                  0 findings
                                </Chip>
                              ) : latest && typeof findingsCount === "number" ? (
                                <Chip variant="caption" color={projectFindingsColor(latest)}>
                                  {findingsCount} {findingsCount === 1 ? "finding" : "findings"}
                                </Chip>
                              ) : (
                                <StatusDot tone="neutral" label="not scanned" />
                              )}
                            </td>

                            <td className="hidden sm:table-cell text-body-2-regular text-text-secondary">
                              {latest ? (
                                <span title={exactTime}>{when || exactTime}</span>
                              ) : (
                                <span className="text-text-tertiary" title={exactTime}>
                                  {when ? `Added ${when}` : "Never scanned"}
                                </span>
                              )}
                            </td>

                            <td className="text-right">
                              <div className="inline-flex items-center justify-end gap-1">
                                <BuiButton
                                  type="button"
                                  variant="ghost"
                                  size="small"
                                  trailingIcon={RiArrowRightSLine}
                                  className="hidden sm:inline-flex"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    navigate(`/user/projects/${project.id}`);
                                  }}
                                >
                                  Open
                                </BuiButton>
                                <ProjectRowMenu
                                  project={project}
                                  onOpen={() => navigate(`/user/projects/${project.id}`)}
                                  onRename={() => setRenamingProject(project)}
                                  onDelete={() => setDeletingProject(project)}
                                />
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </BuiTableCard>

            {recentScans.length > 0 && (
              <ScanHistoryList
                scans={recentScans.slice(0, 12)}
                title="Recent scans"
                showProjectName
                enteringIds={enteringScanIds}
                onCancel={cancelScan}
                emptyTitle="No recent scans"
              />
            )}
          </>
        )}
      </div>

      {renamingProject && (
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
      )}

      {deletingProject && (
        <DeleteProjectModal
          project={deletingProject}
          onClose={() => setDeletingProject(null)}
          onDeleted={(projectId) => {
            setProjects((prev) => prev.filter((p) => p.id !== projectId));
            setRecentScans((prev) => prev.filter((s) => s.project_id !== projectId));
            setDeletingProject(null);
          }}
        />
      )}
    </main>
  );
}
