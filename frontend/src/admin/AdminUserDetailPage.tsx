import { useCallback, useEffect, useState } from "react";
import { Link, useOutletContext, useParams } from "react-router-dom";
import { BuiPageHeader } from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import type { User } from "../lib/api";
import { avatarUrl, formatStatus } from "../lib/avatars";
import { formatLocalDate, formatLocalDateTime } from "../lib/time";

type UserProject = {
  id: string;
  name: string;
  role: string;
  github_repo_full_name: string | null;
  security_level: string;
  criticality: string;
  auto_scan_on_push: boolean;
  scans_count: number;
  created_at: string;
};

type UserStats = {
  projects_count: number;
  scans_count: number;
  active_sessions_count: number;
  total_activities: number;
};

type GitHubConnInfo = {
  github_login: string;
  scopes: string;
  needs_reauth: boolean;
  connected_at: string;
} | null;

type UserDetailResponse = {
  user: User;
  projects: UserProject[];
  github_connection?: GitHubConnInfo;
  stats: UserStats;
};

type ActivityItem = {
  id: string;
  action: string;
  actor_user_id: string | null;
  target_user_id: string | null;
  ip_address: string | null;
  user_agent: string | null;
  before_state: string | null;
  after_state: string | null;
  context_json: string | null;
  created_at: string;
};

type ActivitiesResponse = {
  items: ActivityItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
};

type SessionItem = {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  revoked_at: string | null;
  is_active: boolean;
};

type DetailTab = "overview" | "projects" | "activity" | "sessions" | "integrations" | "security";

export function AdminUserDetailPage() {
  const outlet = useOutletContext<{ onOpenMobileNav?: () => void } | null>();
  const { userId } = useParams<{ userId: string }>();
  const [detail, setDetail] = useState<UserDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>("overview");

  const [activities, setActivities] = useState<ActivityItem[]>([]);
  const [actPage, setActPage] = useState(1);
  const [actPageSize, setActPageSize] = useState(15);
  const [actTotal, setActTotal] = useState(0);
  const [actTotalPages, setActTotalPages] = useState(1);
  const [actFilter, setActFilter] = useState("");
  const [actLoading, setActLoading] = useState(false);

  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);

  const loadDetail = useCallback(async () => {
    if (!userId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await api<UserDetailResponse>(`/admin/users/${userId}`);
      setDetail(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [userId]);

  const loadActivities = useCallback(async () => {
    if (!userId) return;
    setActLoading(true);
    try {
      const params = new URLSearchParams({
        page: String(actPage),
        page_size: String(actPageSize),
      });
      if (actFilter.trim()) {
        params.set("action", actFilter.trim());
      }
      const data = await api<ActivitiesResponse>(`/admin/users/${userId}/activities?${params.toString()}`);
      setActivities(data.items);
      setActTotal(data.total);
      setActTotalPages(data.total_pages);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setActLoading(false);
    }
  }, [userId, actPage, actPageSize, actFilter]);

  const loadSessions = useCallback(async () => {
    if (!userId) return;
    setSessionsLoading(true);
    try {
      const data = await api<{ items: SessionItem[] }>(`/admin/users/${userId}/sessions`);
      setSessions(data.items);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSessionsLoading(false);
    }
  }, [userId]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  useEffect(() => {
    loadActivities();
  }, [loadActivities]);

  useEffect(() => {
    if (detailTab === "sessions") {
      loadSessions();
    }
  }, [detailTab, loadSessions]);

  async function runAction(action: string, extra?: Record<string, unknown>) {
    if (!detail || !userId) return;
    const u = detail.user;
    setNotice(null);
    setError(null);
    try {
      setBusyAction(action);
      if (action === "edit") {
        const display_name = prompt("Display name", u.display_name);
        if (display_name === null) return;
        const email = prompt("Email address", u.email);
        if (email === null) return;
        const role = prompt("Role: admin or user", u.role);
        if (role === null) return;
        await api(`/admin/users/${userId}`, {
          method: "PATCH",
          body: JSON.stringify({ display_name, email, role }),
        });
        setNotice("User profile updated.");
      } else if (action === "role") {
        const nextRole = extra?.role as string;
        if (!confirm(`Change ${u.display_name}'s role to ${nextRole}?`)) return;
        await api(`/admin/users/${userId}`, {
          method: "PATCH",
          body: JSON.stringify({ role: nextRole }),
        });
        setNotice(`User role updated to ${nextRole}.`);
      } else if (action === "suspend") {
        const reason = prompt(`Suspend ${u.display_name}? Optional reason:`, "");
        if (reason === null) return;
        await api(`/admin/users/${userId}/suspend`, {
          method: "POST",
          body: JSON.stringify({ reason }),
        });
        setNotice("User suspended and active sessions revoked.");
      } else if (action === "deactivate") {
        if (!confirm(`Deactivate ${u.display_name}? All active sessions will be revoked.`)) return;
        await api(`/admin/users/${userId}/deactivate`, { method: "POST" });
        setNotice("User deactivated.");
      } else if (action === "revoke-sessions") {
        if (!confirm(`Force logout ${u.display_name} from all active sessions?`)) return;
        const res = await api<{ revoked_count: number }>(`/admin/users/${userId}/revoke-sessions`, { method: "POST" });
        setNotice(`Revoked ${res.revoked_count} active session(s).`);
      } else if (action === "revoke-single-session") {
        const sid = extra?.sessionId as string;
        await api(`/admin/users/${userId}/sessions/${sid}`, { method: "DELETE" });
        setNotice("Session revoked.");
      } else if (action === "force-password-reset") {
        if (!confirm(`Force password reset for ${u.display_name} and revoke all sessions?`)) return;
        const res = await api<{ message: string }>(`/admin/users/${userId}/force-password-reset`, { method: "POST" });
        setNotice(res.message);
      } else if (action === "verify-email") {
        if (!confirm(`Manually mark ${u.email} as verified?`)) return;
        await api(`/admin/users/${userId}/verify-email`, { method: "POST" });
        setNotice("Email marked as verified.");
      } else if (action === "resend-verification") {
        const res = await api<{ message: string }>(`/admin/users/${userId}/resend-verification`, { method: "POST" });
        setNotice(res.message);
      } else if (action === "revoke-github") {
        if (!confirm(`Revoke ${u.display_name}'s GitHub OAuth connection?`)) return;
        await api(`/admin/users/${userId}/revoke-github`, { method: "POST" });
        setNotice("GitHub OAuth connection revoked.");
      } else {
        await api(`/admin/users/${userId}/${action}`, { method: "POST" });
        setNotice(`Action "${action}" completed.`);
      }
      await Promise.all([loadDetail(), loadActivities(), detailTab === "sessions" ? loadSessions() : Promise.resolve()]);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  function exportActivitiesCsv() {
    if (!activities.length || !detail) return;
    const headers = ["created_at", "action", "ip_address", "before_state", "after_state", "context_json"];
    const escape = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const rows = activities.map((ev) =>
      [ev.created_at, ev.action, ev.ip_address || "", ev.before_state || "", ev.after_state || "", ev.context_json || ""]
        .map(escape)
        .join(","),
    );
    const blob = new Blob([[headers.join(","), ...rows].join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `veritas-activity-${detail.user.username || detail.user.id}-p${actPage}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (loading && !detail) {
    return (
      <main className="admin-main">
        <div className="empty-state">Loading user profile…</div>
      </main>
    );
  }

  if (!detail) {
    return (
      <main className="admin-main">
        <div className="notice error" role="alert">
          {error || "User not found."}
        </div>
        <p style={{ marginTop: 16 }}>
          <Link className="sec-btn-outline" to="/admin/directory">
            Back to Users
          </Link>
        </p>
      </main>
    );
  }

  const { user, projects, github_connection: gh, stats } = detail;

  return (
    <main className="admin-main">
      <BuiPageHeader
        breadcrumbs={[
          { label: "Administration", to: "/admin" },
          { label: "Users", to: "/admin/directory" },
          { label: user.display_name },
        ]}
        title={
          <span className="flex flex-wrap items-center gap-2.5">
            <span className="user-avatar !size-10">
              <img className="avatar-art" src={avatarUrl(user.avatar)} alt="" width={80} height={80} />
            </span>
            <span>{user.display_name}</span>
            <span className={`badge ${user.status}`}>{formatStatus(user.status)}</span>
            <span className="badge">{user.role}</span>
          </span>
        }
        subtitle={
          <>
            @{user.username || "—"} · {user.email}
            {user.created_at ? ` · Joined ${formatLocalDate(user.created_at)}` : ""}
            {user.last_login_at ? ` · Last login ${formatLocalDateTime(user.last_login_at)}` : ""}
          </>
        }
        actions={
          <>
            <button type="button" className="sec-btn-outline" disabled={busyAction !== null} onClick={() => runAction("edit")}>
              Edit profile
            </button>
            {user.status === "pending_approval" && (
              <>
                <button type="button" className="btn" disabled={busyAction !== null} onClick={() => runAction("approve")}>
                  Approve
                </button>
                <button type="button" className="sec-btn-outline danger-text" disabled={busyAction !== null} onClick={() => runAction("reject")}>
                  Reject
                </button>
              </>
            )}
            {user.status === "active" && (
              <button type="button" className="sec-btn-outline danger-text" disabled={busyAction !== null} onClick={() => runAction("suspend")}>
                Suspend user
              </button>
            )}
            {user.status === "suspended" && (
              <button type="button" className="btn" disabled={busyAction !== null} onClick={() => runAction("unsuspend")}>
                Unsuspend user
              </button>
            )}
            {user.status === "deactivated" && (
              <button type="button" className="btn" disabled={busyAction !== null} onClick={() => runAction("reactivate")}>
                Reactivate
              </button>
            )}
          </>
        }
        onOpenMobileNav={outlet?.onOpenMobileNav}
      />

      {error && (
        <div className="notice error" role="alert" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      {notice && (
        <div className="notice" role="status" style={{ marginBottom: 16 }}>
          {notice}
        </div>
      )}

      <div className="mb-4">
        <div className="admin-tabs-bar" role="tablist" aria-label="User detail sections">
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "overview"}
            className={`admin-tab-pill ${detailTab === "overview" ? "active" : ""}`}
            onClick={() => setDetailTab("overview")}
          >
            Overview
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "projects"}
            className={`admin-tab-pill ${detailTab === "projects" ? "active" : ""}`}
            onClick={() => setDetailTab("projects")}
          >
            <span>Projects</span>
            <span className="admin-tab-count">{projects.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "activity"}
            className={`admin-tab-pill ${detailTab === "activity" ? "active" : ""}`}
            onClick={() => setDetailTab("activity")}
          >
            <span>Activity</span>
            <span className="admin-tab-count">{actTotal}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "sessions"}
            className={`admin-tab-pill ${detailTab === "sessions" ? "active" : ""}`}
            onClick={() => setDetailTab("sessions")}
          >
            <span>Sessions</span>
            <span className="admin-tab-count">{stats.active_sessions_count}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "integrations"}
            className={`admin-tab-pill ${detailTab === "integrations" ? "active" : ""}`}
            onClick={() => setDetailTab("integrations")}
          >
            <span>GitHub</span>
            <span className="admin-tab-count">{gh ? "1" : "0"}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "security"}
            className={`admin-tab-pill ${detailTab === "security" ? "active" : ""}`}
            onClick={() => setDetailTab("security")}
          >
            Access &amp; Security
          </button>
        </div>
      </div>

      <div>
          {detailTab === "overview" && (
            <>
              <section className="dash-metrics" aria-label="User summary metrics" style={{ marginBottom: 20 }}>
                <div className="dash-metric">
                  <span>Projects</span>
                  <strong>{stats.projects_count}</strong>
                </div>
                <div className="dash-metric">
                  <span>Scans Run</span>
                  <strong>{stats.scans_count}</strong>
                </div>
                <div className="dash-metric">
                  <span>Active Sessions</span>
                  <strong>{stats.active_sessions_count}</strong>
                </div>
                <div className="dash-metric">
                  <span>Audit Events</span>
                  <strong>{stats.total_activities}</strong>
                </div>
              </section>

              <section className="dash-panel">
                <div className="dash-panel-head" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                  <h2>Account Details</h2>
                  {!user.email_verified_at && (
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {user.status === "pending_verification" && (
                        <button
                          type="button"
                          className="sec-btn-outline"
                          disabled={busyAction !== null}
                          onClick={() => runAction("resend-verification")}
                        >
                          Resend verification
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn"
                        disabled={busyAction !== null}
                        onClick={() => runAction("verify-email")}
                      >
                        Verify email manually
                      </button>
                    </div>
                  )}
                </div>
                <div className="dash-panel-body">
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 16 }}>
                    <div>
                      <small style={{ color: "var(--muted)", display: "block" }}>User ID</small>
                      <code>{user.id}</code>
                    </div>
                    <div>
                      <small style={{ color: "var(--muted)", display: "block" }}>Email Verified</small>
                      <strong>{user.email_verified_at ? formatLocalDateTime(user.email_verified_at) : "Not verified"}</strong>
                    </div>
                    <div>
                      <small style={{ color: "var(--muted)", display: "block" }}>Last Login</small>
                      <strong>{user.last_login_at ? formatLocalDateTime(user.last_login_at) : "Never"}</strong>
                    </div>
                    <div>
                      <small style={{ color: "var(--muted)", display: "block" }}>Password Reset Required</small>
                      <strong>{user.force_password_reset ? "Yes" : "No"}</strong>
                    </div>
                  </div>
                </div>
              </section>
            </>
          )}

          {detailTab === "projects" && (
            <section className="dash-panel">
              <div className="dash-panel-head">
                <h2>Available Projects ({projects.length})</h2>
              </div>
              <div className="dash-panel-body" style={{ padding: 0 }}>
                <div className="table-wrap" style={{ border: "none", margin: 0 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Project</th>
                        <th>Role</th>
                        <th>Repository</th>
                        <th>Security Level</th>
                        <th>Scans</th>
                        <th>Created</th>
                      </tr>
                    </thead>
                    <tbody>
                      {!projects.length ? (
                        <tr>
                          <td colSpan={6}>
                            <div className="empty-state compact">No projects associated with this user.</div>
                          </td>
                        </tr>
                      ) : (
                        projects.map((p) => (
                          <tr key={p.id}>
                            <td>
                              <b>{p.name}</b>
                            </td>
                            <td>
                              <span className="badge">{p.role}</span>
                            </td>
                            <td>{p.github_repo_full_name || "—"}</td>
                            <td>{p.security_level}</td>
                            <td>{p.scans_count}</td>
                            <td>{formatLocalDate(p.created_at)}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          )}

          {detailTab === "activity" && (
            <section className="dash-panel">
              <div className="dash-panel-head" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                <h2>User Activity ({actTotal})</h2>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  <input
                    type="search"
                    placeholder="Filter by action…"
                    aria-label="Filter activities by action"
                    value={actFilter}
                    onChange={(e) => {
                      setActFilter(e.target.value);
                      setActPage(1);
                    }}
                    style={{ minWidth: 160 }}
                  />
                  <select
                    aria-label="Activities per page"
                    value={actPageSize}
                    onChange={(e) => {
                      setActPageSize(Number(e.target.value));
                      setActPage(1);
                    }}
                  >
                    <option value={10}>10 / page</option>
                    <option value={15}>15 / page</option>
                    <option value={30}>30 / page</option>
                    <option value={50}>50 / page</option>
                  </select>
                  <button
                    type="button"
                    className="sec-btn-outline"
                    disabled={!activities.length}
                    onClick={exportActivitiesCsv}
                  >
                    Export CSV
                  </button>
                </div>
              </div>
              <div className="dash-panel-body" style={{ padding: 0 }}>
                <div className="table-wrap" style={{ border: "none", margin: 0 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Action</th>
                        <th>IP Address</th>
                        <th>Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {actLoading && !activities.length ? (
                        <tr>
                          <td colSpan={4}>
                            <div className="empty-state compact">Loading activity…</div>
                          </td>
                        </tr>
                      ) : !activities.length ? (
                        <tr>
                          <td colSpan={4}>
                            <div className="empty-state compact">No activity recorded for this user.</div>
                          </td>
                        </tr>
                      ) : (
                        activities.map((ev) => (
                          <tr key={ev.id}>
                            <td style={{ whiteSpace: "nowrap" }}>{formatLocalDateTime(ev.created_at)}</td>
                            <td>
                              <span className="badge">{ev.action}</span>
                            </td>
                            <td>{ev.ip_address || "—"}</td>
                            <td style={{ maxWidth: 360, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {ev.context_json || ev.after_state || "—"}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>

                <div className="admin-pagination">
                  <span className="admin-pagination-info">
                    Page {actPage} of {actTotalPages} · {actTotal} total events
                  </span>
                  <div className="admin-pagination-controls">
                    <button type="button" className="sec-btn-outline" disabled={actPage <= 1 || actLoading} onClick={() => setActPage(1)}>
                      First
                    </button>
                    <button
                      type="button"
                      className="sec-btn-outline"
                      disabled={actPage <= 1 || actLoading}
                      onClick={() => setActPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      className="sec-btn-outline"
                      disabled={actPage >= actTotalPages || actLoading}
                      onClick={() => setActPage((p) => Math.min(actTotalPages, p + 1))}
                    >
                      Next
                    </button>
                    <button
                      type="button"
                      className="sec-btn-outline"
                      disabled={actPage >= actTotalPages || actLoading}
                      onClick={() => setActPage(actTotalPages)}
                    >
                      Last
                    </button>
                  </div>
                </div>
              </div>
            </section>
          )}

          {detailTab === "sessions" && (
            <section className="dash-panel">
              <div className="dash-panel-head" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                <h2>Sessions ({stats.active_sessions_count} active)</h2>
                <button
                  type="button"
                  className="sec-btn-outline danger-text"
                  disabled={busyAction !== null || stats.active_sessions_count === 0}
                  onClick={() => runAction("revoke-sessions")}
                >
                  Revoke all sessions
                </button>
              </div>
              <div className="dash-panel-body" style={{ padding: 0 }}>
                <div className="table-wrap" style={{ border: "none", margin: 0 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Status</th>
                        <th>IP Address</th>
                        <th>Client / User-Agent</th>
                        <th>Last Seen</th>
                        <th>Expires</th>
                        <th className="col-actions">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sessionsLoading && !sessions.length ? (
                        <tr>
                          <td colSpan={6}>
                            <div className="empty-state compact">Loading sessions…</div>
                          </td>
                        </tr>
                      ) : !sessions.length ? (
                        <tr>
                          <td colSpan={6}>
                            <div className="empty-state compact">No sessions recorded.</div>
                          </td>
                        </tr>
                      ) : (
                        sessions.map((s) => (
                          <tr key={s.id}>
                            <td>
                              <span className={`badge ${s.is_active ? "active" : "deactivated"}`}>
                                {s.is_active ? "active" : s.revoked_at ? "revoked" : "expired"}
                              </span>
                            </td>
                            <td>{s.ip_address || "—"}</td>
                            <td style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {s.user_agent || "—"}
                            </td>
                            <td style={{ whiteSpace: "nowrap" }}>{formatLocalDateTime(s.last_seen_at)}</td>
                            <td style={{ whiteSpace: "nowrap" }}>{formatLocalDateTime(s.expires_at)}</td>
                            <td className="col-actions">
                              {s.is_active ? (
                                <button
                                  type="button"
                                  className="sec-btn-outline danger-text"
                                  disabled={busyAction !== null}
                                  onClick={() => runAction("revoke-single-session", { sessionId: s.id })}
                                >
                                  Revoke
                                </button>
                              ) : (
                                "—"
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          )}

          {detailTab === "integrations" && (
            <section className="dash-panel">
              <div className="dash-panel-head">
                <h2>Connected Integrations</h2>
              </div>
              <div className="dash-panel-body">
                {!gh ? (
                  <div className="empty-state compact">No external OAuth integrations connected for this user.</div>
                ) : (
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
                    <div>
                      <strong>GitHub OAuth (@{gh.github_login})</strong>
                      <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "0.875rem" }}>
                        Connected {formatLocalDateTime(gh.connected_at)} · Scopes: <code>{gh.scopes || "default"}</code>
                        {gh.needs_reauth ? " · Re-authentication required" : ""}
                      </p>
                    </div>
                    <button
                      type="button"
                      className="sec-btn-outline danger-text"
                      disabled={busyAction !== null}
                      onClick={() => runAction("revoke-github")}
                    >
                      Revoke GitHub access
                    </button>
                  </div>
                )}
              </div>
            </section>
          )}

          {detailTab === "security" && (
            <section className="dash-panel">
              <div className="dash-panel-head">
                <h2>Access &amp; Security Controls</h2>
              </div>
              <div className="dash-panel-body" style={{ display: "grid", gap: 16 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                  <div>
                    <strong>Role &amp; Privileges</strong>
                    <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "0.875rem" }}>
                      Current role: <span className="badge">{user.role}</span>. Administrators have full access to `/admin/`.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="sec-btn-outline"
                    disabled={busyAction !== null}
                    onClick={() => runAction("role", { role: user.role === "admin" ? "user" : "admin" })}
                  >
                    {user.role === "admin" ? "Demote to user" : "Promote to admin"}
                  </button>
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap", borderTop: "1px solid var(--border)", paddingTop: 14 }}>
                  <div>
                    <strong>Session Management</strong>
                    <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "0.875rem" }}>
                      Currently {stats.active_sessions_count} active session(s). Force logout revokes all session tokens immediately.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="sec-btn-outline"
                    disabled={busyAction !== null}
                    onClick={() => runAction("revoke-sessions")}
                  >
                    Force logout
                  </button>
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap", borderTop: "1px solid var(--border)", paddingTop: 14 }}>
                  <div>
                    <strong>Password Reset</strong>
                    <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "0.875rem" }}>
                      Require the user to reset their password and email them a one-time reset link.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="sec-btn-outline"
                    disabled={busyAction !== null}
                    onClick={() => runAction("force-password-reset")}
                  >
                    Force password reset
                  </button>
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap", borderTop: "1px solid var(--border)", paddingTop: 14 }}>
                  <div>
                    <strong>Account Status</strong>
                    <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "0.875rem" }}>
                      Current status: <span className={`badge ${user.status}`}>{formatStatus(user.status)}</span>
                    </p>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    {user.status === "active" && (
                      <>
                        <button
                          type="button"
                          className="sec-btn-outline danger-text"
                          disabled={busyAction !== null}
                          onClick={() => runAction("suspend")}
                        >
                          Suspend user
                        </button>
                        <button
                          type="button"
                          className="sec-btn-outline danger-text"
                          disabled={busyAction !== null}
                          onClick={() => runAction("deactivate")}
                        >
                          Deactivate
                        </button>
                      </>
                    )}
                    {user.status === "suspended" && (
                      <button
                        type="button"
                        className="btn"
                        disabled={busyAction !== null}
                        onClick={() => runAction("unsuspend")}
                      >
                        Unsuspend user
                      </button>
                    )}
                    {user.status === "deactivated" && (
                      <button
                        type="button"
                        className="btn"
                        disabled={busyAction !== null}
                        onClick={() => runAction("reactivate")}
                      >
                        Reactivate
                      </button>
                    )}
                  </div>
                </div>
              </div>
            </section>
          )}
      </div>
    </main>
  );
}
