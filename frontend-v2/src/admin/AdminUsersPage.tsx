import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  RiCheckLine,
  RiDownloadLine,
  RiHistoryLine,
  RiLogoutBoxLine,
  RiMore2Fill,
  RiPencilLine,
  RiProhibitedLine,
  RiRestartLine,
  RiShieldUserLine,
  RiUserFollowLine,
  RiUserUnfollowLine,
} from "@remixicon/react";
import {
  ActionMenu,
  AlertBanner,
  Badge,
  Button,
  DataTableCard,
  EmptyState,
  Modal,
  PageHeader,
  PageLoader,
  Panel,
  SearchField,
  SelectField,
  Switch,
  Tabs,
  TextField,
  useToast,
  type ActionMenuItem,
  type BadgeTone,
} from "@/design-system";
import { api, type User } from "@/lib/api";
import { avatarUrl, formatStatus } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { relativeTime } from "@/lib/scanDisplay";
import { formatLocalDateTime } from "@/lib/time";

const PAGE_SIZE = 25;

type QuickEvent = { created_at: string; action: string; ip_address?: string | null };

function accountStatusTone(status: string): BadgeTone {
  const s = (status || "").toLowerCase();
  if (s === "active") return "success";
  if (s === "pending_approval" || s === "pending_verification") return "medium";
  if (s === "suspended" || s === "deactivated" || s === "rejected") return "critical";
  return "neutral";
}

/** Platform identity governance directory with React Aria edit, suspend, and audit modals. */
export function AdminUsersPage() {
  useDocumentTitle("User Directory · VERITAS Admin");
  const navigate = useNavigate();
  const { push } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [users, setUsers] = useState<User[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [q, setQ] = useState(() => searchParams.get("q") || "");
  const [status, setStatus] = useState(() => searchParams.get("status") || "");
  const [roleFilter, setRoleFilter] = useState(() => searchParams.get("role") || "");
  const [page, setPage] = useState(() => Math.max(1, Number(searchParams.get("page")) || 1));

  const [autoApprove, setAutoApprove] = useState(false);
  const [settingsBusy, setSettingsBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Edit profile modal state
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [editName, setEditName] = useState("");
  const [editEmail, setEditEmail] = useState("");
  const [editRole, setEditRole] = useState<"user" | "admin">("user");
  const [editBusy, setEditBusy] = useState(false);

  // Suspend user modal state
  const [suspendingUser, setSuspendingUser] = useState<User | null>(null);
  const [suspendReason, setSuspendReason] = useState("");
  const [suspendBusy, setSuspendBusy] = useState(false);

  // Quick history modal state
  const [historyUser, setHistoryUser] = useState<User | null>(null);
  const [historyEvents, setHistoryEvents] = useState<QuickEvent[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const fetchUsers = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api<{ items: User[]; total: number }>(
        `/admin/users?q=${encodeURIComponent(q)}&account_status=${encodeURIComponent(status)}&role=${encodeURIComponent(roleFilter)}&page=${page}&page_size=${PAGE_SIZE}`,
      );
      setUsers(data.items || []);
      setTotal(data.total || 0);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Could not load directory.");
    } finally {
      setLoading(false);
    }
  }, [q, status, roleFilter, page]);

  useEffect(() => {
    api<{ auto_approve_on_signup: boolean }>("/admin/settings")
      .then((res) => setAutoApprove(Boolean(res.auto_approve_on_signup)))
      .catch(() => {});
  }, []);

  useEffect(() => {
    void fetchUsers();
  }, [fetchUsers]);

  useEffect(() => {
    const next = new URLSearchParams();
    if (q) next.set("q", q);
    if (status) next.set("status", status);
    if (roleFilter) next.set("role", roleFilter);
    if (page > 1) next.set("page", String(page));
    setSearchParams(next, { replace: true });
  }, [q, status, roleFilter, page, setSearchParams]);

  async function toggleAutoApprove(next: boolean) {
    setSettingsBusy(true);
    try {
      const res = await api<{ auto_approve_on_signup: boolean }>("/admin/settings", {
        method: "PATCH",
        body: JSON.stringify({ auto_approve_on_signup: next }),
      });
      setAutoApprove(Boolean(res.auto_approve_on_signup));
      push(
        res.auto_approve_on_signup ? "Auto-approve signups enabled" : "Manual signup review enabled",
        "success",
      );
    } catch (err) {
      push((err as Error).message || "Could not update policy", "error");
    } finally {
      setSettingsBusy(false);
    }
  }

  async function handleQuickAction(action: string, u: User) {
    try {
      if (action === "details") {
        navigate(`/admin/directory/${u.id}`);
        return;
      }
      if (action === "edit") {
        setEditingUser(u);
        setEditName(u.display_name);
        setEditEmail(u.email);
        setEditRole(u.role === "admin" ? "admin" : "user");
        return;
      }
      if (action === "suspend") {
        setSuspendingUser(u);
        setSuspendReason("");
        return;
      }
      if (action === "history") {
        setHistoryUser(u);
        setHistoryEvents([]);
        setHistoryLoading(true);
        try {
          const details = await api<{ audit_events: QuickEvent[] }>(`/admin/users/${u.id}`);
          setHistoryEvents(details.audit_events || []);
        } finally {
          setHistoryLoading(false);
        }
        return;
      }
      if (action === "revoke-sessions") {
        await api(`/admin/users/${u.id}/revoke-sessions`, { method: "POST" });
        push(`Forced logout for ${u.display_name}`, "info");
      } else {
        await api(`/admin/users/${u.id}/${action}`, { method: "POST" });
        push(`Executed "${action}" for ${u.display_name}`, "success");
      }
      await fetchUsers();
    } catch (err) {
      push((err as Error).message || "Action failed", "error");
    }
  }

  async function submitEditUser(e: FormEvent) {
    e.preventDefault();
    if (!editingUser || editBusy) return;
    setEditBusy(true);
    try {
      await api(`/admin/users/${editingUser.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          display_name: editName.trim(),
          email: editEmail.trim(),
          role: editRole,
        }),
      });
      push(`Updated ${editName.trim()}`, "success");
      setEditingUser(null);
      await fetchUsers();
    } catch (err) {
      push((err as Error).message || "Could not update user", "error");
    } finally {
      setEditBusy(false);
    }
  }

  async function submitSuspendUser(e: FormEvent) {
    e.preventDefault();
    if (!suspendingUser || suspendBusy) return;
    setSuspendBusy(true);
    try {
      await api(`/admin/users/${suspendingUser.id}/suspend`, {
        method: "POST",
        body: JSON.stringify({ reason: suspendReason.trim() }),
      });
      push(`Suspended ${suspendingUser.display_name}`, "info");
      setSuspendingUser(null);
      await fetchUsers();
    } catch (err) {
      push((err as Error).message || "Could not suspend user", "error");
    } finally {
      setSuspendBusy(false);
    }
  }

  function buildMenuItems(user: User): ActionMenuItem[] {
    const items: ActionMenuItem[] = [
      { id: "details", label: "View full profile", icon: RiShieldUserLine },
      { id: "edit", label: "Edit profile & role", icon: RiPencilLine },
      { id: "history", label: "Quick audit history", icon: RiHistoryLine },
      { id: "revoke-sessions", label: "Force logout", icon: RiLogoutBoxLine },
    ];
    if (user.status === "pending_approval") {
      items.push(
        { type: "separator", id: "sep-approve" },
        { id: "approve", label: "Approve account", icon: RiCheckLine },
        { id: "reject", label: "Reject signup", icon: RiUserUnfollowLine, tone: "danger" },
      );
    }
    if (user.status === "active") {
      items.push(
        { type: "separator", id: "sep-status" },
        { id: "suspend", label: "Suspend account", icon: RiProhibitedLine, tone: "danger" },
        { id: "deactivate", label: "Deactivate", icon: RiUserUnfollowLine, tone: "danger" },
      );
    }
    if (user.status === "suspended") {
      items.push({ type: "separator", id: "sep-unsusp" }, { id: "unsuspend", label: "Unsuspend", icon: RiRestartLine });
    }
    if (user.status === "deactivated") {
      items.push({ type: "separator", id: "sep-react" }, { id: "reactivate", label: "Reactivate", icon: RiUserFollowLine });
    }
    return items;
  }

  function exportUsersCsv() {
    if (!users.length) return;
    const headers = ["id", "display_name", "username", "email", "role", "status", "last_login_at", "created_at"];
    const escape = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const rows = users.map((u) =>
      [u.id, u.display_name, u.username || "", u.email, u.role, u.status, u.last_login_at || "", u.created_at || ""]
        .map(escape)
        .join(","),
    );
    const blob = new Blob([[headers.join(","), ...rows].join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `veritas-users-${status || "all"}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title="User Directory"
        subtitle="Manage account lifecycles, approval queues, role promotions, and active sessions."
        actions={
          <div className="flex flex-wrap items-center gap-3">
            <Panel className="flex items-center gap-3 px-3 py-1.5">
              <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                Auto-approve signups
              </span>
              <Switch
                checked={autoApprove}
                disabled={settingsBusy}
                onChange={(next) => void toggleAutoApprove(next)}
                ariaLabel="Auto approve verified signups"
              />
            </Panel>
            <Button
              type="button"
              variant="secondary"
              leadingIcon={RiDownloadLine}
              disabled={!users.length}
              onClick={exportUsersCsv}
            >
              Export CSV
            </Button>
          </div>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          size="sm"
          ariaLabel="Filter users by status"
          value={status || "all"}
          onChange={(next) => {
            setStatus(next === "all" ? "" : next);
            setPage(1);
          }}
          items={[
            { id: "all", label: "All" },
            { id: "active", label: "Active" },
            { id: "pending_approval", label: "Pending Approval" },
            { id: "pending_verification", label: "Pending Verify" },
            { id: "suspended", label: "Suspended" },
            { id: "deactivated", label: "Deactivated" },
          ]}
        />

        <div className="flex flex-wrap items-center gap-2">
          <SelectField
            aria-label="Filter by role"
            value={roleFilter}
            onChange={(e) => {
              setRoleFilter(e.target.value);
              setPage(1);
            }}
            className="h-9 text-[12.5px]"
          >
            <option value="">All roles</option>
            <option value="user">Users</option>
            <option value="admin">Admins</option>
          </SelectField>
          <SearchField
            value={q}
            onChange={(val) => {
              setQ(val);
              setPage(1);
            }}
            placeholder="Search name, @handle, or email…"
            className="w-full sm:w-64"
          />
        </div>
      </div>

      <DataTableCard
        kicker="Accounts"
        title={`${total} matching ${total === 1 ? "account" : "accounts"}`}
        footer={
          totalPages > 1 ? (
            <>
              <span className="text-[12px] text-[var(--text-muted)] tabular-nums">
                Page {page} of {totalPages}
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  Next
                </Button>
              </div>
            </>
          ) : undefined
        }
      >
        {loading ? (
          <PageLoader label="Loading user directory…" />
        ) : users.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title="No matching accounts"
              description="Adjust status filters or clear search terms."
              action={
                status || roleFilter || q ? (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setStatus("");
                      setRoleFilter("");
                      setQ("");
                      setPage(1);
                    }}
                  >
                    Reset filters
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <table className="v-table">
            <thead>
              <tr>
                <th>Account</th>
                <th>Role</th>
                <th>Status</th>
                <th className="hidden md:table-cell">Last Login</th>
                <th className="hidden sm:table-cell">Created</th>
                <th className="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr
                  key={u.id}
                  onClick={() => navigate(`/admin/directory/${u.id}`)}
                  className="cursor-pointer transition-colors hover:bg-[var(--bg-subtle)]/65"
                >
                  <td>
                    <div className="flex items-center gap-2.5">
                      <img
                        src={avatarUrl(u.avatar || "slate")}
                        alt=""
                        className="size-8 shrink-0 rounded-full border border-[var(--border-subtle)] object-cover"
                      />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate text-[13.5px] font-semibold text-[var(--text-primary)]">
                            {u.display_name}
                          </span>
                          {u.username ? (
                            <span className="font-mono text-[11.5px] text-[var(--text-muted)]">
                              @{u.username}
                            </span>
                          ) : null}
                        </div>
                        <span className="block truncate font-mono text-[12px] text-[var(--text-muted)]">
                          {u.email}
                        </span>
                      </div>
                    </div>
                  </td>
                  <td>
                    <Badge size="sm" tone={u.role === "admin" ? "ai" : "neutral"} className="capitalize">
                      {u.role}
                    </Badge>
                  </td>
                  <td>
                    <Badge size="sm" tone={accountStatusTone(u.status)}>
                      {formatStatus(u.status)}
                    </Badge>
                  </td>
                  <td className="hidden md:table-cell text-[12px] text-[var(--text-secondary)]">
                    {u.last_login_at ? relativeTime(u.last_login_at) || formatLocalDateTime(u.last_login_at) : "Never"}
                  </td>
                  <td className="hidden sm:table-cell text-[12px] text-[var(--text-muted)] tabular-nums">
                    {relativeTime(u.created_at) || "—"}
                  </td>
                  <td className="text-right" onClick={(e) => e.stopPropagation()}>
                    <div className="inline-flex items-center justify-end gap-1.5">
                      <Link
                        to={`/admin/directory/${u.id}`}
                        className="ss-btn ss-btn--ghost ss-btn--xs hidden sm:inline-flex no-underline"
                      >
                        Inspect
                      </Link>
                      <ActionMenu
                        ariaLabel={`Actions for ${u.display_name}`}
                        trigger={
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            iconOnly
                            leadingIcon={RiMore2Fill}
                            aria-label={`More actions for ${u.display_name}`}
                          />
                        }
                        items={buildMenuItems(u)}
                        onAction={(actionId) => void handleQuickAction(actionId, u)}
                      />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </DataTableCard>

      {/* Edit Profile Modal */}
      <Modal
        open={Boolean(editingUser)}
        onOpenChange={(open) => {
          if (!open && !editBusy) setEditingUser(null);
        }}
        title={editingUser ? `Edit ${editingUser.display_name}` : "Edit user"}
        subtitle="Update identity profile or escalate role privileges."
        size="sm"
        footer={
          <>
            <Button type="button" variant="secondary" disabled={editBusy} onClick={() => setEditingUser(null)}>
              Cancel
            </Button>
            <Button type="submit" form="admin-edit-user-form" variant="primary" loading={editBusy}>
              Save profile
            </Button>
          </>
        }
      >
        <form id="admin-edit-user-form" onSubmit={submitEditUser} className="flex flex-col gap-3.5">
          <TextField label="Display name" value={editName} onChange={(e) => setEditName(e.target.value)} required />
          <TextField label="Email" type="email" value={editEmail} onChange={(e) => setEditEmail(e.target.value)} required />
          <SelectField label="Platform role" value={editRole} onChange={(e) => setEditRole(e.target.value as "user" | "admin")}>
            <option value="user">User</option>
            <option value="admin">Administrator</option>
          </SelectField>
        </form>
      </Modal>

      {/* Suspend Account Modal */}
      <Modal
        open={Boolean(suspendingUser)}
        onOpenChange={(open) => {
          if (!open && !suspendBusy) setSuspendingUser(null);
        }}
        title={suspendingUser ? `Suspend ${suspendingUser.display_name}` : "Suspend user"}
        subtitle="Suspending revokes all active browser sessions immediately."
        badge={<Badge tone="critical">Access Revocation</Badge>}
        size="sm"
        footer={
          <>
            <Button type="button" variant="secondary" disabled={suspendBusy} onClick={() => setSuspendingUser(null)}>
              Cancel
            </Button>
            <Button type="submit" form="admin-suspend-form" variant="danger" loading={suspendBusy}>
              Confirm suspend
            </Button>
          </>
        }
      >
        <form id="admin-suspend-form" onSubmit={submitSuspendUser} className="flex flex-col gap-3">
          <TextField
            label="Suspension reason (optional)"
            value={suspendReason}
            onChange={(e) => setSuspendReason(e.target.value)}
            placeholder="e.g. Compromised credential report"
            autoFocus
          />
        </form>
      </Modal>

      {/* Quick History Modal */}
      <Modal
        open={Boolean(historyUser)}
        onOpenChange={(open) => {
          if (!open) setHistoryUser(null);
        }}
        title={historyUser ? `${historyUser.display_name} · Quick Audit` : "User history"}
        subtitle={historyUser?.email}
        size="md"
        footer={
          historyUser ? (
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={() => {
                const target = historyUser.id;
                setHistoryUser(null);
                navigate(`/admin/directory/${target}`);
              }}
            >
              Open full user dossier
            </Button>
          ) : undefined
        }
      >
        {historyLoading ? (
          <PageLoader label="Loading account audit events…" />
        ) : historyEvents.length === 0 ? (
          <p className="m-0 py-4 text-[13px] text-[var(--text-muted)]">No audit events recorded for this account yet.</p>
        ) : (
          <ul className="m-0 list-none divide-y divide-[var(--border-subtle)] p-0">
            {historyEvents.slice(0, 15).map((ev, idx) => (
              <li key={`${ev.created_at}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 py-2 text-[12.5px]">
                <Badge size="sm" tone="neutral" mono>{ev.action}</Badge>
                <span className="font-mono text-[11.5px] text-[var(--text-muted)]">
                  {formatLocalDateTime(ev.created_at)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Modal>
    </main>
  );
}
