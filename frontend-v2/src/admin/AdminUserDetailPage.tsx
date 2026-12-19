import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useParams } from "react-router-dom";
import {
  RiArrowLeftLine,
  RiCheckLine,
  RiDeleteBinLine,
  RiFolderShield2Line,
  RiGithubFill,
  RiHistoryLine,
  RiKey2Line,
  RiLogoutBoxLine,
  RiMailCheckLine,
  RiMailSendLine,
  RiPencilLine,
  RiProhibitedLine,
  RiRestartLine,
  RiShieldCheckLine,
  RiTeamLine,
  RiUserFollowLine,
  RiUserUnfollowLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  ButtonLink,
  ConfirmButton,
  DataTableCard,
  EmptyState,
  KpiGrid,
  Modal,
  PageHeader,
  PageLoader,
  Panel,
  SelectField,
  StatusDot,
  Tabs,
  TextField,
  useToast,
  type BadgeTone,
  type KpiItem,
} from "@/design-system";
import { api, type User } from "@/lib/api";
import { avatarUrl, formatStatus } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { relativeTime } from "@/lib/scanDisplay";
import { formatLocalDateTime } from "@/lib/time";

type ProjectSummary = {
  id: string;
  name: string;
  role: string;
  github_repo_full_name?: string | null;
  security_level: string;
  criticality?: string | null;
  auto_scan_on_push: boolean;
  scans_count: number;
  created_at: string;
};

type UserDetailPayload = {
  user: User;
  projects: ProjectSummary[];
  github_connection?: {
    github_login: string;
    scopes?: string | null;
    needs_reauth: boolean;
    connected_at: string;
  } | null;
  stats: {
    projects_count: number;
    scans_count: number;
    active_sessions_count: number;
    total_activities: number;
  };
};

type ActivityItem = {
  id: string;
  action: string;
  summary?: string;
  severity?: string;
  ip_address?: string | null;
  location_label?: string | null;
  created_at: string;
};

type SessionItem = {
  id: string;
  ip_address?: string | null;
  user_agent?: string | null;
  created_at: string;
  last_seen_at?: string | null;
  expires_at: string;
  revoked_at?: string | null;
  is_active: boolean;
};

function statusBadgeTone(status: string): BadgeTone {
  const s = (status || "").toLowerCase();
  if (s === "active") return "success";
  if (s === "pending_approval" || s === "pending_verification") return "medium";
  if (s === "suspended" || s === "deactivated" || s === "rejected") return "critical";
  return "neutral";
}

/** Complete administrator dossier for inspecting & governing an account, workspaces, and sessions. */
export function AdminUserDetailPage() {
  const { userId } = useParams<{ userId: string }>();
  const { push } = useToast();

  const [detail, setDetail] = useState<UserDetailPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const [detailTab, setDetailTab] = useState<"overview" | "activities" | "sessions">("overview");

  const [activities, setActivities] = useState<ActivityItem[]>([]);
  const [actPage, setActPage] = useState(1);
  const [actTotalPages, setActTotalPages] = useState(1);
  const [actFilter, setActFilter] = useState("");
  const [actLoading, setActLoading] = useState(false);

  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);

  // Edit & Suspend Modals (zero browser prompt/confirm)
  const [editOpen, setEditOpen] = useState(false);
  const [editName, setEditName] = useState("");
  const [editEmail, setEditEmail] = useState("");
  const [editRole, setEditRole] = useState<"user" | "admin">("user");

  const [suspendOpen, setSuspendOpen] = useState(false);
  const [suspendReason, setSuspendReason] = useState("");

  useDocumentTitle(detail ? `${detail.user.display_name} · User Dossier` : "User Dossier · VERITAS Admin");

  const loadDetail = useCallback(async () => {
    if (!userId) return;
    setLoading(true);
    try {
      const res = await api<UserDetailPayload>(`/admin/users/${userId}`);
      setDetail(res);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Could not load user profile.");
    } finally {
      setLoading(false);
    }
  }, [userId]);

  const loadActivities = useCallback(async () => {
    if (!userId) return;
    setActLoading(true);
    try {
      const params = new URLSearchParams({ page: String(actPage), page_size: "20" });
      if (actFilter.trim()) params.set("action", actFilter.trim());
      const res = await api<{ items: ActivityItem[]; total_pages: number }>(
        `/admin/users/${userId}/activities?${params.toString()}`,
      );
      setActivities(res.items || []);
      setActTotalPages(res.total_pages || 1);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setActLoading(false);
    }
  }, [userId, actPage, actFilter]);

  const loadSessions = useCallback(async () => {
    if (!userId) return;
    setSessionsLoading(true);
    try {
      const res = await api<{ items: SessionItem[] }>(`/admin/users/${userId}/sessions`);
      setSessions(res.items || []);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSessionsLoading(false);
    }
  }, [userId]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  useEffect(() => {
    if (detailTab === "activities") void loadActivities();
  }, [detailTab, loadActivities]);

  useEffect(() => {
    if (detailTab === "sessions") void loadSessions();
  }, [detailTab, loadSessions]);

  async function execAction(action: string, body?: Record<string, unknown>, message?: string) {
    if (!userId) return;
    setBusyAction(action);
    setError(null);
    try {
      if (action === "revoke-single-session") {
        await api(`/admin/users/${userId}/sessions/${body?.sessionId as string}`, { method: "DELETE" });
        await loadSessions();
      } else if (action === "patch-role") {
        await api(`/admin/users/${userId}`, {
          method: "PATCH",
          body: JSON.stringify({ role: body?.role }),
        });
      } else if (action === "suspend") {
        await api(`/admin/users/${userId}/suspend`, {
          method: "POST",
          body: JSON.stringify(body || {}),
        });
      } else {
        const res = await api<{ message?: string }>(`/admin/users/${userId}/${action}`, { method: "POST" });
        if (res.message && !message) message = res.message;
      }
      push(message || `Executed "${action}"`, "success");
      await loadDetail();
      if (detailTab === "sessions") await loadSessions();
    } catch (err) {
      setError((err as Error).message);
      push((err as Error).message || "Action failed", "error");
    } finally {
      setBusyAction(null);
    }
  }

  async function handleEditSubmit(e: FormEvent) {
    e.preventDefault();
    if (!userId) return;
    setBusyAction("edit");
    try {
      await api(`/admin/users/${userId}`, {
        method: "PATCH",
        body: JSON.stringify({
          display_name: editName.trim(),
          email: editEmail.trim(),
          role: editRole,
        }),
      });
      push("Account profile updated", "success");
      setEditOpen(false);
      await loadDetail();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSuspendSubmit(e: FormEvent) {
    e.preventDefault();
    await execAction("suspend", { reason: suspendReason.trim() }, "User suspended and sessions revoked");
    setSuspendOpen(false);
  }

  if (loading && !detail) {
    return <PageLoader label="Loading account dossier…" />;
  }

  if (!detail) {
    return (
      <main className="mx-auto flex w-full max-w-[1160px] flex-1 flex-col gap-4 px-4 py-6 sm:px-6">
        <AlertBanner tone="error">{error || "User not found."}</AlertBanner>
        <ButtonLink to="/admin/directory" variant="secondary" leadingIcon={RiArrowLeftLine}>
          Back to directory
        </ButtonLink>
      </main>
    );
  }

  const { user, projects, github_connection, stats } = detail;

  const kpis: KpiItem[] = [
    { label: "Projects", value: stats.projects_count, icon: RiFolderShield2Line },
    { label: "Scans Triggered", value: stats.scans_count, icon: RiShieldCheckLine },
    {
      label: "Active Sessions",
      value: stats.active_sessions_count,
      icon: RiTeamLine,
      deltaTone: stats.active_sessions_count > 0 ? "success" : "neutral",
    },
    { label: "Audit Events", value: stats.total_activities, icon: RiHistoryLine },
  ];

  return (
    <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        breadcrumbs={[
          { label: "Users", to: "/admin/directory" },
          { label: user.display_name },
        ]}
        leading={
          <img
            src={avatarUrl(user.avatar || "slate")}
            alt={user.display_name}
            className="size-12 rounded-[8px] border border-[var(--border-control)] object-cover"
          />
        }
        title={
          <span className="flex flex-wrap items-center gap-2">
            <span>{user.display_name}</span>
            <Badge tone={user.role === "admin" ? "ai" : "neutral"} className="capitalize">
              {user.role}
            </Badge>
            <Badge tone={statusBadgeTone(user.status)}>{formatStatus(user.status)}</Badge>
          </span>
        }
        subtitle={
          <span className="font-mono text-[12.5px]">
            {user.username ? `@${user.username} · ` : ""}
            {user.email} · ID {user.id.slice(0, 8)}
          </span>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ButtonLink to="/admin/directory" variant="secondary" leadingIcon={RiArrowLeftLine}>
              Directory
            </ButtonLink>
            <Button
              type="button"
              variant="secondary"
              leadingIcon={RiPencilLine}
              onClick={() => {
                setEditName(user.display_name);
                setEditEmail(user.email);
                setEditRole(user.role === "admin" ? "admin" : "user");
                setEditOpen(true);
              }}
            >
              Edit account
            </Button>
          </div>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <KpiGrid items={kpis} />

      {/* Governance Control Toolbar */}
      <Panel calibrated>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="m-0 text-[14.5px] font-semibold text-[var(--text-primary)]">
              Lifecycle &amp; Security Controls
            </h2>
            <p className="m-0 text-[12px] text-[var(--text-muted)]">
              All state transitions are appended to the immutable SHA-256 ledger.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {user.status === "pending_approval" ? (
              <>
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  leadingIcon={RiCheckLine}
                  loading={busyAction === "approve"}
                  onClick={() => void execAction("approve", undefined, "User approved and activated")}
                >
                  Approve
                </Button>
                <ConfirmButton
                  variant="danger"
                  size="sm"
                  confirmLabel="Confirm reject"
                  onConfirm={() => void execAction("reject", undefined, "Signup rejected")}
                >
                  Reject
                </ConfirmButton>
              </>
            ) : null}

            {user.status === "pending_verification" ? (
              <>
                <ConfirmButton
                  size="sm"
                  variant="secondary"
                  confirmLabel="Verify email?"
                  onConfirm={() => void execAction("verify-email", undefined, "Email marked verified")}
                >
                  <RiMailCheckLine className="size-3.5" aria-hidden="true" />
                  Mark verified
                </ConfirmButton>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  leadingIcon={RiMailSendLine}
                  loading={busyAction === "resend-verification"}
                  onClick={() => void execAction("resend-verification")}
                >
                  Resend verification
                </Button>
              </>
            ) : null}

            {user.status === "active" ? (
              <>
                <Button
                  type="button"
                  variant="danger"
                  size="sm"
                  leadingIcon={RiProhibitedLine}
                  onClick={() => {
                    setSuspendReason("");
                    setSuspendOpen(true);
                  }}
                >
                  Suspend
                </Button>
                <ConfirmButton
                  variant="danger"
                  size="sm"
                  confirmLabel="Confirm deactivate"
                  onConfirm={() => void execAction("deactivate", undefined, "Account deactivated")}
                >
                  <RiUserUnfollowLine className="size-3.5" aria-hidden="true" />
                  Deactivate
                </ConfirmButton>
              </>
            ) : null}

            {user.status === "suspended" ? (
              <Button
                type="button"
                variant="primary"
                size="sm"
                leadingIcon={RiRestartLine}
                loading={busyAction === "unsuspend"}
                onClick={() => void execAction("unsuspend", undefined, "Account unsuspended")}
              >
                Unsuspend
              </Button>
            ) : null}

            {user.status === "deactivated" ? (
              <Button
                type="button"
                variant="primary"
                size="sm"
                leadingIcon={RiUserFollowLine}
                loading={busyAction === "reactivate"}
                onClick={() => void execAction("reactivate", undefined, "Account reactivated")}
              >
                Reactivate
              </Button>
            ) : null}

            <ConfirmButton
              size="sm"
              variant="secondary"
              confirmLabel="Confirm logout all"
              onConfirm={() => void execAction("revoke-sessions", undefined, "All active sessions revoked")}
            >
              <RiLogoutBoxLine className="size-3.5" aria-hidden="true" />
              Force logout
            </ConfirmButton>

            <ConfirmButton
              size="sm"
              variant="secondary"
              confirmLabel="Force password reset?"
              onConfirm={() => void execAction("force-password-reset")}
            >
              <RiKey2Line className="size-3.5" aria-hidden="true" />
              Force reset
            </ConfirmButton>
          </div>
        </div>
      </Panel>

      <Tabs
        ariaLabel="Account dossier sections"
        value={detailTab}
        onChange={setDetailTab}
        items={[
          { id: "overview", label: "Workspaces & GitHub", count: projects.length },
          { id: "activities", label: "Audit Trail", count: stats.total_activities },
          { id: "sessions", label: "Active Sessions", count: stats.active_sessions_count },
        ]}
      />

      {detailTab === "overview" ? (
        <div className="flex flex-col gap-4">
          {github_connection ? (
            <Panel className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <span className="flex size-9 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]">
                  <RiGithubFill className="size-5" aria-hidden="true" />
                </span>
                <div>
                  <span className="block text-[13.5px] font-bold text-[var(--text-primary)]">
                    @{github_connection.github_login}
                  </span>
                  <span className="text-[12px] text-[var(--text-muted)]">
                    Connected {formatLocalDateTime(github_connection.connected_at)}
                    {github_connection.scopes ? ` · ${github_connection.scopes}` : ""}
                  </span>
                </div>
                {github_connection.needs_reauth ? (
                  <StatusDot tone="yellow" label="Needs reauth" />
                ) : (
                  <StatusDot tone="green" label="Valid token" />
                )}
              </div>
              <ConfirmButton
                variant="danger"
                size="sm"
                confirmLabel="Revoke GitHub OAuth?"
                onConfirm={() => void execAction("revoke-github", undefined, "GitHub token revoked")}
              >
                Revoke GitHub token
              </ConfirmButton>
            </Panel>
          ) : null}

          <DataTableCard kicker="Workspaces" title={`${projects.length} associated repositories`}>
            {projects.length === 0 ? (
              <div className="p-4">
                <EmptyState icon={RiFolderShield2Line} title="No projects" description="This user does not own or belong to any projects." />
              </div>
            ) : (
              <table className="v-table">
                <thead>
                  <tr>
                    <th>Project</th>
                    <th>Role</th>
                    <th>Policy</th>
                    <th>Scans</th>
                    <th className="hidden sm:table-cell">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {projects.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <span className="block font-semibold text-[var(--text-primary)]">{p.name}</span>
                        {p.github_repo_full_name ? (
                          <span className="font-mono text-[11.5px] text-[var(--text-muted)]">{p.github_repo_full_name}</span>
                        ) : null}
                      </td>
                      <td>
                        <Badge size="sm" tone={p.role === "owner" ? "ai" : "neutral"} className="capitalize">
                          {p.role.replace(/_/g, " ")}
                        </Badge>
                      </td>
                      <td className="capitalize text-[12.5px]">
                        {p.security_level}
                        {p.auto_scan_on_push ? " · Auto-scan" : ""}
                      </td>
                      <td className="font-mono tabular-nums">{p.scans_count}</td>
                      <td className="hidden sm:table-cell text-[12px] text-[var(--text-muted)]">
                        {relativeTime(p.created_at) || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </DataTableCard>
        </div>
      ) : detailTab === "activities" ? (
        <DataTableCard
          kicker="User Activity"
          title="Account-scoped audit trail"
          controls={
            <TextField
              aria-label="Filter action name"
              value={actFilter}
              onChange={(e) => {
                setActFilter(e.target.value);
                setActPage(1);
              }}
              placeholder="Filter action (e.g. login)…"
              className="h-8 w-52"
            />
          }
          footer={
            actTotalPages > 1 ? (
              <>
                <span className="text-[12px] text-[var(--text-muted)]">
                  Page {actPage} of {actTotalPages}
                </span>
                <div className="flex gap-1.5">
                  <Button type="button" size="xs" variant="secondary" disabled={actPage <= 1} onClick={() => setActPage((p) => p - 1)}>
                    Previous
                  </Button>
                  <Button type="button" size="xs" variant="secondary" disabled={actPage >= actTotalPages} onClick={() => setActPage((p) => p + 1)}>
                    Next
                  </Button>
                </div>
              </>
            ) : undefined
          }
        >
          {actLoading ? (
            <PageLoader label="Loading activities…" />
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Summary</th>
                  <th className="hidden sm:table-cell">Origin IP</th>
                  <th className="text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {activities.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <Badge size="sm" tone="neutral" mono>{a.action}</Badge>
                    </td>
                    <td className="text-[12.5px] text-[var(--text-secondary)]">{a.summary || "—"}</td>
                    <td className="hidden sm:table-cell font-mono text-[12px] text-[var(--text-muted)]">
                      {a.ip_address || "—"}
                    </td>
                    <td className="text-right font-mono text-[11.5px] text-[var(--text-muted)]">
                      {formatLocalDateTime(a.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </DataTableCard>
      ) : (
        <DataTableCard kicker="Authentication" title={`${sessions.length} recorded browser sessions`}>
          {sessionsLoading ? (
            <PageLoader label="Loading sessions…" />
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>IP Address</th>
                  <th className="hidden md:table-cell">User Agent</th>
                  <th>Last Seen</th>
                  <th className="text-right">Revoke</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <StatusDot tone={s.is_active ? "green" : "neutral"} label={s.is_active ? "Active" : "Revoked"} />
                    </td>
                    <td className="font-mono text-[12.5px]">{s.ip_address || "—"}</td>
                    <td className="hidden md:table-cell max-w-[320px] truncate text-[12px] text-[var(--text-muted)]">
                      {s.user_agent || "—"}
                    </td>
                    <td className="text-[12px] text-[var(--text-secondary)]">
                      {s.last_seen_at ? relativeTime(s.last_seen_at) : formatLocalDateTime(s.created_at)}
                    </td>
                    <td className="text-right">
                      {s.is_active ? (
                        <ConfirmButton
                          size="xs"
                          variant="danger"
                          confirmLabel="Confirm revoke"
                          onConfirm={() =>
                            void execAction("revoke-single-session", { sessionId: s.id }, "Session revoked")
                          }
                        >
                          <RiDeleteBinLine className="size-3.5" aria-hidden="true" />
                          Revoke
                        </ConfirmButton>
                      ) : (
                        <span className="text-[12px] text-[var(--text-muted)]">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </DataTableCard>
      )}

      {/* Edit Modal */}
      <Modal
        open={editOpen}
        onOpenChange={setEditOpen}
        title="Edit Account Profile & Role"
        size="sm"
        footer={
          <>
            <Button type="button" variant="secondary" onClick={() => setEditOpen(false)}>Cancel</Button>
            <Button type="submit" form="dossier-edit-form" variant="primary" loading={busyAction === "edit"}>
              Save updates
            </Button>
          </>
        }
      >
        <form id="dossier-edit-form" onSubmit={handleEditSubmit} className="flex flex-col gap-3.5">
          <TextField label="Display name" value={editName} onChange={(e) => setEditName(e.target.value)} required />
          <TextField label="Email" type="email" value={editEmail} onChange={(e) => setEditEmail(e.target.value)} required />
          <SelectField label="Role" value={editRole} onChange={(e) => setEditRole(e.target.value as "user" | "admin")}>
            <option value="user">User</option>
            <option value="admin">Administrator</option>
          </SelectField>
        </form>
      </Modal>

      {/* Suspend Modal */}
      <Modal
        open={suspendOpen}
        onOpenChange={setSuspendOpen}
        title={`Suspend ${user.display_name}`}
        subtitle="Provide an optional reason logged in the system audit trail."
        badge={<Badge tone="critical">Suspend</Badge>}
        size="sm"
        footer={
          <>
            <Button type="button" variant="secondary" onClick={() => setSuspendOpen(false)}>Cancel</Button>
            <Button type="submit" form="dossier-suspend-form" variant="danger" loading={busyAction === "suspend"}>
              Confirm suspend
            </Button>
          </>
        }
      >
        <form id="dossier-suspend-form" onSubmit={handleSuspendSubmit} className="flex flex-col gap-3">
          <TextField
            label="Reason (optional)"
            value={suspendReason}
            onChange={(e) => setSuspendReason(e.target.value)}
            placeholder="e.g. Policy violation"
            autoFocus
          />
        </form>
      </Modal>
    </main>
  );
}
