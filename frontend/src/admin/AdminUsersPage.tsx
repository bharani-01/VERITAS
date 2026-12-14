import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate, useOutletContext, useSearchParams } from "react-router-dom";
import { RiDownloadLine } from "@remixicon/react";
import { BuiButton } from "../components/boardui/Button";
import { BuiPageHeader, BuiSearchPill } from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import type { User } from "../lib/api";
import { avatarUrl, formatStatus } from "../lib/avatars";
import { formatLocalDate, formatLocalDateTime } from "../lib/time";

type MenuPos = { top: number; left: number };

const PAGE_SIZE = 25;

export function AdminUsersPage() {
  const outlet = useOutletContext<{ onOpenMobileNav?: () => void } | null>();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [users, setUsers] = useState<User[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState(() => searchParams.get("status") || "");
  const [activeTab, setActiveTab] = useState<"users" | "policy">("users");
  const [autoApprove, setAutoApprove] = useState(false);
  const [savingAutoApprove, setSavingAutoApprove] = useState(false);
  const [openMenu, setOpenMenu] = useState<string | null>(null);
  const [menuPos, setMenuPos] = useState<MenuPos | null>(null);

  useEffect(() => {
    const fromUrl = searchParams.get("status") || "";
    setStatus(fromUrl);
    setPage(1);
  }, [searchParams]);

  useEffect(() => {
    api<{ auto_approve_on_signup: boolean }>("/admin/settings")
      .then((res) => setAutoApprove(Boolean(res.auto_approve_on_signup)))
      .catch(() => {});
  }, []);

  async function toggleAutoApprove() {
    const next = !autoApprove;
    setSavingAutoApprove(true);
    try {
      const res = await api<{ auto_approve_on_signup: boolean }>("/admin/settings", {
        method: "PATCH",
        body: JSON.stringify({ auto_approve_on_signup: next }),
      });
      setAutoApprove(Boolean(res.auto_approve_on_signup));
    } catch (error) {
      alert((error as Error).message);
    } finally {
      setSavingAutoApprove(false);
    }
  }

  async function fetchUsers() {
    const data = await api<{ items: User[]; total: number }>(
      `/admin/users?q=${encodeURIComponent(q)}&account_status=${encodeURIComponent(status)}&page=${page}&page_size=${PAGE_SIZE}`,
    );
    setUsers(data.items);
    setTotal(data.total ?? data.items.length);
  }

  useEffect(() => {
    fetchUsers().catch((error: Error) => alert(error.message));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, status, page]);

  useEffect(() => {
    const close = () => {
      setOpenMenu(null);
      setMenuPos(null);
    };
    document.addEventListener("click", close);
    window.addEventListener("resize", close);
    window.addEventListener("scroll", close, true);
    return () => {
      document.removeEventListener("click", close);
      window.removeEventListener("resize", close);
      window.removeEventListener("scroll", close, true);
    };
  }, []);

  async function runAction(action: string, id: string) {
    setOpenMenu(null);
    setMenuPos(null);
    try {
      if (action === "details") {
        navigate(`/admin/directory/${id}`);
        return;
      }
      if (action === "edit") {
        const current = users.find((x) => x.id === id);
        if (!current) return;
        const display_name = prompt("Display name", current.display_name);
        if (display_name === null) return;
        const email = prompt("Email address", current.email);
        if (email === null) return;
        const role = prompt("Role: admin or user", current.role);
        if (role === null) return;
        await api(`/admin/users/${id}`, {
          method: "PATCH",
          body: JSON.stringify({ display_name, email, role }),
        });
      } else if (action === "suspend") {
        const reason = prompt("Reason for suspending this user (optional):", "");
        if (reason === null) return;
        await api(`/admin/users/${id}/suspend`, {
          method: "POST",
          body: JSON.stringify({ reason }),
        });
      } else if (action === "revoke-sessions") {
        await api(`/admin/users/${id}/revoke-sessions`, { method: "POST" });
      } else if (action === "history") {
        const details = await api<{ audit_events: { created_at: string; action: string }[] }>(`/admin/users/${id}`);
        alert(
          details.audit_events.map((x) => `${formatLocalDateTime(x.created_at)} — ${x.action}`).join("\n") ||
            "No audit events yet.",
        );
      } else {
        await api(`/admin/users/${id}/${action}`, { method: "POST" });
      }
      await fetchUsers();
    } catch (error) {
      alert((error as Error).message);
    }
  }

  function menuItems(user: User) {
    const items: { action?: string; label?: string; danger?: boolean; sep?: boolean }[] = [
      { action: "details", label: "View details" },
      { action: "edit", label: "Edit profile" },
      { action: "history", label: "Quick history" },
      { action: "revoke-sessions", label: "Force logout" },
    ];
    if (user.status === "pending_approval") {
      items.push({ sep: true }, { action: "approve", label: "Approve" }, { action: "reject", label: "Reject", danger: true });
    }
    if (user.status === "active") {
      items.push(
        { sep: true },
        { action: "suspend", label: "Suspend", danger: true },
        { action: "deactivate", label: "Deactivate", danger: true },
      );
    }
    if (user.status === "suspended") items.push({ sep: true }, { action: "unsuspend", label: "Unsuspend" });
    if (user.status === "deactivated") items.push({ sep: true }, { action: "reactivate", label: "Reactivate" });
    return items;
  }

  function openRowMenu(userId: string, trigger: HTMLElement) {
    if (openMenu === userId) {
      setOpenMenu(null);
      setMenuPos(null);
      return;
    }
    const rect = trigger.getBoundingClientRect();
    const width = 188;
    const approxHeight = 220;
    let left = rect.right - width;
    let top = rect.bottom + 4;
    if (left < 8) left = 8;
    if (left + width > window.innerWidth - 8) left = Math.max(8, window.innerWidth - width - 8);
    if (top + approxHeight > window.innerHeight - 8) top = Math.max(8, rect.top - approxHeight - 4);
    setMenuPos({ top, left });
    setOpenMenu(userId);
  }

  const openUser = users.find((u) => u.id === openMenu) || null;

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

  return (
    <main className="admin-main">
      <BuiPageHeader
        breadcrumbs={[
          { label: "Administration", to: "/admin" },
          { label: "Users" },
        ]}
        title="Users"
        subtitle="Approve, manage, and audit account access. Click any user for full details."
        onOpenMobileNav={outlet?.onOpenMobileNav}
        actions={
          <BuiButton
            type="button"
            variant="secondary"
            leadingIcon={RiDownloadLine}
            onClick={exportUsersCsv}
            disabled={!users.length}
          >
            Export CSV
          </BuiButton>
        }
      />

      <div className="admin-split">
        <aside className="admin-side-nav" aria-label="User management navigation">
          <div className="admin-side-group">
            <div className="admin-side-label">Directory</div>
            {[
              { key: "all", label: "All Users", statusVal: "" },
              { key: "pending_approval", label: "Pending Approval", statusVal: "pending_approval" },
              { key: "pending_verification", label: "Unverified Email", statusVal: "pending_verification" },
              { key: "active", label: "Active", statusVal: "active" },
              { key: "suspended", label: "Suspended", statusVal: "suspended" },
              { key: "deactivated", label: "Deactivated", statusVal: "deactivated" },
              { key: "rejected", label: "Rejected", statusVal: "rejected" },
            ].map((item) => {
              const isActive = activeTab === "users" && status === item.statusVal;
              return (
                <button
                  key={item.key}
                  type="button"
                  className={`admin-side-item ${isActive ? "active" : ""}`}
                  onClick={() => {
                    setActiveTab("users");
                    setStatus(item.statusVal);
                    setPage(1);
                  }}
                >
                  <span>{item.label}</span>
                  {isActive && <span className="admin-side-count">{total}</span>}
                </button>
              );
            })}
          </div>

          <div className="admin-side-group">
            <div className="admin-side-label">Policies</div>
            <button
              type="button"
              className={`admin-side-item ${activeTab === "policy" ? "active" : ""}`}
              onClick={() => setActiveTab("policy")}
            >
              <span>Signup Policy</span>
              <span className="admin-side-count">{autoApprove ? "ON" : "OFF"}</span>
            </button>
          </div>
        </aside>

        <div className="admin-split-content">

      {activeTab === "policy" ? (
        <section className="dash-panel">
          <div className="dash-panel-head">
            <h2>Signup & Onboarding Policy</h2>
          </div>
          <div className="dash-panel-body" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
            <div>
              <strong style={{ display: "block", marginBottom: 4 }}>Auto-approve verified accounts on signup</strong>
              <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.9rem" }}>
                When enabled, new users who verify their email address are immediately activated without waiting for manual administrator approval.
              </p>
            </div>
            <label className="admin-toggle">
              <input
                type="checkbox"
                checked={autoApprove}
                disabled={savingAutoApprove}
                onChange={toggleAutoApprove}
              />
              <span>
                <strong>{autoApprove ? "Enabled" : "Disabled"}</strong>
              </span>
            </label>
          </div>
        </section>
      ) : (
        <>
      <div className="toolbar" aria-label="Filters">
        <BuiSearchPill
          value={q}
          onChange={(next) => {
            setQ(next);
            setPage(1);
          }}
          placeholder="Search name, username, or email…"
          ariaLabel="Search users"
          className="flex-1 min-w-[220px]"
        />
        <select
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(1);
          }}
          aria-label="Filter by status"
        >
          <option value="">All statuses</option>
          <option value="pending_verification">Pending verification</option>
          <option value="pending_approval">Pending approval</option>
          <option value="active">Active</option>
          <option value="suspended">Suspended</option>
          <option value="rejected">Rejected</option>
          <option value="deactivated">Deactivated</option>
        </select>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>Status</th>
              <th>Activity</th>
              <th className="col-actions">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {!users.length ? (
              <tr>
                <td colSpan={5}>
                  <div className="empty-state">
                    <strong>No users match</strong>
                    Adjust search or status filters.
                  </div>
                </td>
              </tr>
            ) : (
              users.map((u) => {
                const activity = u.last_login_at || u.email_verified_at
                  ? formatLocalDate(u.last_login_at || u.email_verified_at)
                  : "—";
                return (
                  <tr
                    key={u.id}
                    className="admin-user-row"
                    onClick={() => navigate(`/admin/directory/${u.id}`)}
                  >
                    <td>
                      <div className="user-cell">
                        <span className="user-avatar">
                          <img className="avatar-art" src={avatarUrl(u.avatar)} alt="" width={80} height={80} loading="lazy" />
                        </span>
                        <span>
                          <b>{u.display_name}</b>
                          <small>
                            @{u.username || "—"} · {u.email}
                          </small>
                        </span>
                      </div>
                    </td>
                    <td>{u.role}</td>
                    <td>
                      <span className={`badge ${u.status}`}>{formatStatus(u.status)}</span>
                    </td>
                    <td>{activity}</td>
                    <td className="col-actions">
                      <div className={`menu ${openMenu === u.id ? "open" : ""}`}>
                        <button
                          type="button"
                          className="menu-trigger"
                          aria-label={`Manage ${u.display_name}`}
                          aria-haspopup="menu"
                          aria-expanded={openMenu === u.id}
                          onClick={(e) => {
                            e.stopPropagation();
                            openRowMenu(u.id, e.currentTarget);
                          }}
                        >
                          <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
                            <circle cx="12" cy="5" r="1.4" fill="currentColor" stroke="none" />
                            <circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none" />
                            <circle cx="12" cy="19" r="1.4" fill="currentColor" stroke="none" />
                          </svg>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
      {total > PAGE_SIZE && (
        <div className="admin-pagination">
          <span className="admin-pagination-info">
            Page {page} of {Math.max(1, Math.ceil(total / PAGE_SIZE))} · {total} users
          </span>
          <div className="admin-pagination-controls">
            <button
              type="button"
              className="sec-btn-outline"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              Previous
            </button>
            <button
              type="button"
              className="sec-btn-outline"
              disabled={page >= Math.ceil(total / PAGE_SIZE)}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </button>
          </div>
        </div>
      )}
        </>
      )}
        </div>
      </div>
      {openUser &&
        menuPos &&
        createPortal(
          <div
            className="menu-panel menu-panel-fixed"
            role="menu"
            style={{ top: menuPos.top, left: menuPos.left }}
            onClick={(e) => e.stopPropagation()}
          >
            {menuItems(openUser).map((item, index) =>
              item.sep ? (
                <div className="menu-sep" role="separator" key={`sep-${index}`} />
              ) : (
                <button
                  key={item.action}
                  type="button"
                  className={item.danger ? "danger" : ""}
                  onClick={() => runAction(item.action!, openUser.id)}
                >
                  {item.label}
                </button>
              ),
            )}
          </div>,
          document.body,
        )}
    </main>
  );
}
