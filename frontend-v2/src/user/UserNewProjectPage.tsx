import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  RiAddLine,
  RiArrowLeftLine,
  RiCheckboxCircleFill,
  RiExternalLinkLine,
  RiFolderShield2Line,
  RiGitBranchLine,
  RiGithubFill,
  RiLockLine,
  RiRefreshLine,
  RiShieldCheckLine,
} from "@remixicon/react";
import { GitHubBotInstallPrompt } from "@/components/GitHubBotInstallPrompt";
import {
  AlertBanner,
  Badge,
  Button,
  ButtonLink,
  Checkbox,
  ConfirmButton,
  EmptyState,
  PageHeader,
  PageLoader,
  Panel,
  SearchField,
  SelectField,
  Spinner,
  StatusDot,
  Switch,
  TextArea,
  TextField,
  useToast,
} from "@/design-system";
import { api } from "@/lib/api";
import { useDocumentTitle } from "@/lib/documentTitle";
import { relativeTime } from "@/lib/scanDisplay";
import type { Project } from "@/lib/workspace";
import { cx } from "@/utils/cx";

type GitHubStatus = {
  configured: boolean;
  connected: boolean;
  needs_reauth?: boolean;
  github_login?: string | null;
  avatar_url?: string | null;
  scopes?: string | null;
  connected_at?: string | null;
  missing?: string[];
};

type OwnedGitHubRepo = {
  id: number;
  full_name: string;
  name: string;
  private: boolean;
  default_branch?: string | null;
  html_url?: string | null;
  description?: string;
  updated_at?: string | null;
};

type RepoRefsResult = {
  branches: Array<{ name: string; type: string }>;
  tags: Array<{ name: string; type: string }>;
  default?: string | null;
};

type ProjectMode = "github" | "manual";

/** Dedicated onboarding flow for importing a GitHub repository or creating a manual workspace. */
export function UserNewProjectPage() {
  useDocumentTitle("New Project · VERITAS");
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { push } = useToast();

  const [loading, setLoading] = useState(true);
  const [ghStatus, setGhStatus] = useState<GitHubStatus | null>(null);
  const [repos, setRepos] = useState<OwnedGitHubRepo[]>([]);
  const [reposLoading, setReposLoading] = useState(false);
  const [reposError, setReposError] = useState<string | null>(null);

  const [mode, setMode] = useState<ProjectMode>("github");
  const [repoQuery, setRepoQuery] = useState("");
  const [selectedRepo, setSelectedRepo] = useState<OwnedGitHubRepo | null>(null);

  const [refs, setRefs] = useState<RepoRefsResult | null>(null);
  const [refsLoading, setRefsLoading] = useState(false);

  const [name, setName] = useState("");
  const [nameEdited, setNameEdited] = useState(false);
  const [description, setDescription] = useState("");
  const [securityLevel, setSecurityLevel] = useState("strict");
  const [autoScanOnPush, setAutoScanOnPush] = useState(true);
  const [autoScanBranch, setAutoScanBranch] = useState("");
  const [allowDeveloperScans, setAllowDeveloperScans] = useState(false);

  const [busy, setBusy] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const connectedParam = searchParams.get("connected");
  const oauthErrorParam = searchParams.get("error");

  const loadGitHubAndRepos = useCallback(async () => {
    setLoading(true);
    setReposError(null);
    try {
      const status = await api<GitHubStatus>("/workspace/github/status");
      setGhStatus(status);
      if (status.connected && !status.needs_reauth) {
        setReposLoading(true);
        try {
          const res = await api<{ items: OwnedGitHubRepo[] }>("/workspace/github/repos?per_page=60");
          setRepos(res.items || []);
        } catch (err) {
          setReposError((err as Error).message || "Could not load owned GitHub repositories.");
        } finally {
          setReposLoading(false);
        }
      } else {
        setRepos([]);
        if (!status.configured) setMode("manual");
      }
    } catch (err) {
      setError((err as Error).message || "Failed to query GitHub integration status.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadGitHubAndRepos();
  }, [loadGitHubAndRepos]);

  useEffect(() => {
    if (connectedParam === "1") {
      push("GitHub account connected successfully", "success");
      const next = new URLSearchParams(searchParams);
      next.delete("connected");
      setSearchParams(next, { replace: true });
    }
    if (oauthErrorParam) {
      setError(`GitHub authorization returned: ${oauthErrorParam.replace(/_/g, " ")}`);
      const next = new URLSearchParams(searchParams);
      next.delete("error");
      setSearchParams(next, { replace: true });
    }
  }, [connectedParam, oauthErrorParam, push, searchParams, setSearchParams]);

  useEffect(() => {
    if (!selectedRepo) {
      setRefs(null);
      return;
    }
    if (!nameEdited) {
      setName(selectedRepo.name);
    }
    if (!description && selectedRepo.description) {
      setDescription(selectedRepo.description);
    }
    setAutoScanBranch(selectedRepo.default_branch || "main");
    let cancelled = false;
    setRefsLoading(true);
    api<RepoRefsResult>(`/workspace/github/repos/${selectedRepo.id}/refs`)
      .then((res) => {
        if (!cancelled) {
          setRefs(res);
          if (res.default) setAutoScanBranch(res.default);
        }
      })
      .catch(() => {
        if (!cancelled) setRefs(null);
      })
      .finally(() => {
        if (!cancelled) setRefsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedRepo, nameEdited, description]);

  const filteredRepos = useMemo(() => {
    const q = repoQuery.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter(
      (r) =>
        r.full_name.toLowerCase().includes(q) ||
        (r.description || "").toLowerCase().includes(q),
    );
  }, [repos, repoQuery]);

  async function handleDisconnectGitHub() {
    setDisconnecting(true);
    setError(null);
    try {
      await api("/workspace/github/disconnect", { method: "POST" });
      setSelectedRepo(null);
      setRepos([]);
      push("GitHub account disconnected", "info");
      await loadGitHubAndRepos();
    } catch (err) {
      setError((err as Error).message || "Could not disconnect GitHub.");
    } finally {
      setDisconnecting(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError("Project name is required.");
      return;
    }
    if (mode === "github" && !selectedRepo) {
      setError("Choose one of your owned GitHub repositories or switch to Manual Workspace.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api<{ project: Project }>("/workspace/projects", {
        method: "POST",
        body: JSON.stringify({
          name: trimmed,
          description: description.trim(),
          github_repo_id: mode === "github" && selectedRepo ? selectedRepo.id : null,
          security_level: securityLevel,
          auto_scan_on_push: mode === "github" && selectedRepo ? autoScanOnPush : false,
          auto_scan_branch:
            mode === "github" && selectedRepo ? autoScanBranch.trim() || selectedRepo.default_branch || "main" : null,
          allow_developer_scans: allowDeveloperScans,
        }),
      });
      push(`Created workspace "${res.project.name}"`, "success");
      navigate(`/user/projects/${res.project.id}`);
    } catch (err) {
      setError((err as Error).message || "Could not create project.");
      setBusy(false);
    }
  }

  if (loading) {
    return <PageLoader label="Checking GitHub connection & repositories…" />;
  }

  const ghReady = Boolean(ghStatus?.connected && !ghStatus.needs_reauth);

  return (
    <main className="mx-auto flex w-full max-w-[1160px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        breadcrumbs={[
          { label: "Projects", to: "/user/projects" },
          { label: "New project" },
        ]}
        title="Create Security Workspace"
        subtitle="Import an owned GitHub repository with push-webhook monitoring or configure a manual target."
        actions={
          <ButtonLink to="/user/projects" variant="secondary" leadingIcon={RiArrowLeftLine}>
            Back to projects
          </ButtonLink>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      {/* Source Mode Selector */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <button
          type="button"
          onClick={() => setMode("github")}
          className={cx(
            "flex cursor-pointer items-start gap-3 rounded-[8px] border p-4 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
            mode === "github"
              ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)]"
              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--border-control)]",
          )}
        >
          <span className="flex size-9 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)]">
            <RiGithubFill className="size-5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[14px] font-bold text-[var(--text-primary)]">
                Import from GitHub
              </span>
              {ghReady ? (
                <StatusDot tone="green" label={`@${ghStatus?.github_login}`} />
              ) : ghStatus?.needs_reauth ? (
                <Badge tone="high">Reconnect needed</Badge>
              ) : (
                <Badge tone="neutral">OAuth</Badge>
              )}
            </div>
            <p className="m-0 mt-1 text-[12.5px] text-[var(--text-muted)]">
              Verified ownership via OAuth, branch/commit targeting, automatic push scans, and PR fix generation.
            </p>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setMode("manual")}
          className={cx(
            "flex cursor-pointer items-start gap-3 rounded-[8px] border p-4 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
            mode === "manual"
              ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)]"
              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--border-control)]",
          )}
        >
          <span className="flex size-9 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-accent)]">
            <RiFolderShield2Line className="size-5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[14px] font-bold text-[var(--text-primary)]">
                Manual Workspace
              </span>
              <Badge tone="neutral">URL / Ref target</Badge>
            </div>
            <p className="m-0 mt-1 text-[12.5px] text-[var(--text-muted)]">
              Track public HTTPS repository URLs, DAST staging endpoints, and on-demand manual security scans.
            </p>
          </div>
        </button>
      </div>

      {/* GitHub Connection Banner / Picker */}
      {mode === "github" ? (
        <Panel>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                1. Choose Owned Repository
              </h2>
              <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-muted)]">
                Only repositories owned by your authenticated GitHub identity can be attached.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {ghStatus?.connected ? (
                <>
                  <Button
                    type="button"
                    variant="secondary"
                    size="xs"
                    leadingIcon={RiRefreshLine}
                    onClick={() => void loadGitHubAndRepos()}
                  >
                    Refresh repos
                  </Button>
                  <ConfirmButton
                    size="xs"
                    variant="danger"
                    confirmLabel="Confirm disconnect"
                    loading={disconnecting}
                    onConfirm={() => void handleDisconnectGitHub()}
                  >
                    Disconnect GitHub
                  </ConfirmButton>
                </>
              ) : null}
            </div>
          </div>

          {!ghStatus?.configured ? (
            <AlertBanner tone="warning" title="GitHub OAuth not configured">
              Configure GitHub OAuth credentials in the backend environment, or switch to Manual Workspace above.
            </AlertBanner>
          ) : !ghStatus.connected || ghStatus.needs_reauth ? (
            <EmptyState
              icon={RiGithubFill}
              title={ghStatus.needs_reauth ? "GitHub authorization expired" : "Connect your GitHub account"}
              description={
                ghStatus.needs_reauth
                  ? "Re-authenticate with GitHub to refresh repository tokens and list owned repositories."
                  : "Authorize VERITAS with read:user and repo access to import repositories and enable push webhooks."
              }
              action={
                <a
                  href="/workspace/github/authorize"
                  className="ss-btn ss-btn--primary ss-btn--md inline-flex items-center gap-2 no-underline"
                >
                  <RiGithubFill className="size-4" aria-hidden="true" />
                  <span>{ghStatus.needs_reauth ? "Reconnect GitHub" : "Connect GitHub"}</span>
                  <RiExternalLinkLine className="size-3.5" aria-hidden="true" />
                </a>
              }
            />
          ) : reposError ? (
            <AlertBanner tone="error" title="Could not load GitHub repositories">
              {reposError}
            </AlertBanner>
          ) : (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SearchField
                  value={repoQuery}
                  onChange={setRepoQuery}
                  placeholder="Search your repositories…"
                  className="w-full sm:w-72"
                />
                <span className="text-[12px] text-[var(--text-muted)] tabular-nums">
                  {filteredRepos.length} of {repos.length} repositories
                </span>
              </div>

              {reposLoading ? (
                <div className="flex items-center justify-center gap-2 py-8 text-[13px] text-[var(--text-muted)]">
                  <Spinner size="sm" /> Loading repositories…
                </div>
              ) : filteredRepos.length === 0 ? (
                <EmptyState
                  icon={RiGithubFill}
                  title="No matching repositories"
                  description="No owned GitHub repositories matched your filter."
                />
              ) : (
                <div className="grid max-h-[300px] grid-cols-1 gap-2 overflow-y-auto pr-1 sm:grid-cols-2">
                  {filteredRepos.map((repo) => {
                    const active = selectedRepo?.id === repo.id;
                    return (
                      <button
                        key={repo.id}
                        type="button"
                        onClick={() => setSelectedRepo(repo)}
                        className={cx(
                          "flex cursor-pointer items-start justify-between gap-2.5 rounded-[6px] border p-3 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                          active
                            ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)]"
                            : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--border-control)]",
                        )}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-[13px] font-semibold text-[var(--text-primary)]">
                              {repo.full_name}
                            </span>
                            {repo.private ? (
                              <RiLockLine className="size-3.5 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
                            ) : null}
                          </div>
                          {repo.description ? (
                            <p className="m-0 mt-0.5 truncate text-[12px] text-[var(--text-muted)]">
                              {repo.description}
                            </p>
                          ) : null}
                          <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-[var(--text-muted)]">
                            {repo.default_branch ? (
                              <span className="inline-flex items-center gap-1 font-mono">
                                <RiGitBranchLine className="size-3" aria-hidden="true" />
                                {repo.default_branch}
                              </span>
                            ) : null}
                            {repo.updated_at ? <span>Updated {relativeTime(repo.updated_at)}</span> : null}
                          </div>
                        </div>
                        {active ? (
                          <RiCheckboxCircleFill
                            className="size-4.5 shrink-0 text-[var(--text-accent)]"
                            aria-hidden="true"
                          />
                        ) : null}
                      </button>
                    );
                  })}
                </div>
              )}

              {selectedRepo ? (
                <GitHubBotInstallPrompt
                  repoFullName={selectedRepo.full_name}
                  variant="inline"
                  className="mt-1"
                />
              ) : null}
            </div>
          )}
        </Panel>
      ) : null}

      {/* Configuration Form */}
      <Panel>
        <form onSubmit={handleSubmit} className="flex flex-col gap-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                {mode === "github" ? "2. Workspace Policy & Automation" : "Workspace Details"}
              </h2>
              <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-muted)]">
                Configure repository identity, scanner strictness, and webhook triggers.
              </p>
            </div>
            <Badge tone="neutral">
              <RiShieldCheckLine className="size-3.5" aria-hidden="true" />
              Server-validated
            </Badge>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <TextField
              label="Workspace name"
              value={name}
              onChange={(e) => {
                setNameEdited(true);
                setName(e.target.value);
              }}
              required
              maxLength={120}
              placeholder="e.g. payments-core"
            />
            <SelectField
              label="Security policy strictness"
              value={securityLevel}
              onChange={(e) => setSecurityLevel(e.target.value)}
            >
              <option value="strict">Strict (Block on Critical/High & secrets)</option>
              <option value="standard">Standard (Balanced policy threshold)</option>
              <option value="advisory">Advisory (Report only, zero policy gate)</option>
            </SelectField>
          </div>

          <TextArea
            label="Description (optional)"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            maxLength={2000}
            placeholder="Service tier, owner team, or runtime notes…"
          />

          {mode === "github" && selectedRepo ? (
            <div className="flex flex-col gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/60 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                    Auto-scan on GitHub push webhooks
                  </span>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    Automatically trigger differential SAST + secret scanning when commits land on the watched branch.
                  </p>
                </div>
                <Switch
                  checked={autoScanOnPush}
                  onChange={setAutoScanOnPush}
                  ariaLabel="Toggle automatic push scanning"
                />
              </div>

              {autoScanOnPush ? (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {refs && refs.branches.length > 0 ? (
                    <SelectField
                      label="Monitored branch"
                      value={autoScanBranch}
                      onChange={(e) => setAutoScanBranch(e.target.value)}
                    >
                      {refs.branches.map((b) => (
                        <option key={b.name} value={b.name}>
                          {b.name}
                        </option>
                      ))}
                    </SelectField>
                  ) : (
                    <TextField
                      label="Monitored branch"
                      value={autoScanBranch}
                      onChange={(e) => setAutoScanBranch(e.target.value)}
                      placeholder={selectedRepo.default_branch || "main"}
                      hint={refsLoading ? "Resolving branches…" : "Branch watched for push events."}
                    />
                  )}
                </div>
              ) : null}
            </div>
          ) : null}

          <Checkbox
            checked={allowDeveloperScans}
            onChange={setAllowDeveloperScans}
            label="Allow developer collaborators to trigger on-demand scans"
            description="When disabled, only project owners and security leads can initiate scans."
          />

          <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-[var(--border-subtle)] pt-4">
            <ButtonLink to="/user/projects" variant="secondary">
              Cancel
            </ButtonLink>
            <Button type="submit" variant="primary" leadingIcon={RiAddLine} loading={busy}>
              Create project
            </Button>
          </div>
        </form>
      </Panel>
    </main>
  );
}
