import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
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

type UserDetailResponse = {
  user: User;
  projects: UserProject[];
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

export function AdminUserDetailPage() {
  const { userId } = useParams<{ userId: string }>();
  const [detail, setDetail] = useState<UserDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const [activities, setActivities] = useState<ActivityItem[]>([]);
  const [actPage, setActPage] = useState(1);
  const [actPageSize, setActPageSize] = useState(15);
  const [actTotal, setActTotal] = useState(0);
  const [actTotalPages, setActTotalPages] = useState(1);
  const [actFilter, setActFilter] = useState("");
  const [actLoading, setActLoading] = useState(false);
  const [detailTab, setDetailTab] = useState<"overview" | "projects" | "activity" | "security">("overview");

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

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  useEffect(() => {
    loadActivities();
  }, [loadActivities]);

  async function runAction(action: string) {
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
      } else if (action === "force-password-reset") {
        if (!confirm(`Force password reset for ${u.display_name} and revoke all sessions?`)) return;
        const res = await api<{ message: string }>(`/admin/users/${userId}/force-password-reset`, { method: "POST" });
        setNotice(res.message);
      } else {
        await api(`/admin/users/${userId}/${action}`, { method: "POST" });
        setNotice(`Action "${action}" completed.`);
      }
      await Promise.all([loadDetail(), loadActivities()]);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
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

  const { user, projects, stats } = detail;

  return (
    <main className="admin-main">
      <div style={{ marginBottom: 12 }}>
        <Link to="/admin/directory" className="admin-back-link">
          ← Back to Users
        </Link>
      </div>

      <header className="admin-header" style={{ alignItems: "flex-start", gap: 16, flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <span className="user-avatar" style={{ width: 52, height: 52 }}>
            <img className="avatar-art" src={avatarUrl(user.avatar)} alt="" width={80} height={80} />
          </span>
          <div>
            <div className="eyebrow">User Management</div>
            <h1 style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              {user.display_name}
              <span className={`badge ${user.status}`}>{formatStatus(user.status)}</span>
              <span className="badge">{user.role}</span>
            </h1>
            <p>
              @{user.username || "—"} · {user.email}
              {user.created_at ? ` · Joined ${formatLocalDate(user.created_at)}` : ""}
              {user.last_login_at ? ` · Last login ${formatLocalDateTime(user.last_login_at)}` : ""}
            </p>
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            type="button"
            className="sec-btn-outline"
            disabled={busyAction !== null}
            onClick={() => runAction("edit")}
          >
            Edit profile
          </button>

          {user.status === "pending_approval" && (
            <>
              <button
                type="button"
                className="btn"
                disabled={busyAction !== null}
                onClick={() => runAction("approve")}
              >
                Approve
              </button>
              <button
                type="button"
                className="sec-btn-outline danger-text"
                disabled={busyAction !== null}
                onClick={() => runAction("reject")}
              >
                Reject
              </button>
            </>
          )}

          {user.status === "active" && (
            <button
              type="button"
              className="sec-btn-outline danger-text"
              disabled={busyAction !== null}
              onClick={() => runAction("suspend")}
            >
              Suspend user
            </button>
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

          {user.status === "active" && (
            <button
              type="button"
              className="sec-btn-outline danger-text"
              disabled={busyAction !== null}
              onClick={() => runAction("deactivate")}
            >
              Deactivate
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

          <button
            type="button"
            className="sec-btn-outline"
            disabled={busyAction !== null}
            onClick={() => runAction("revoke-sessions")}
          >
            Force logout
          </button>

          <button
            type="button"
            className="sec-btn-outline"
            disabled={busyAction !== null}
            onClick={() => runAction("force-password-reset")}
          >
            Force password reset
          </button>
        </div>
      </header>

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

      <nav className="admin-subnav" aria-label="User detail sections">
        <button
          type="button"
          className={`admin-subnav-tab ${detailTab === "overview" ? "active" : ""}`}
          onClick={() => setDetailTab("overview")}
        >
          Overview
        </button>
        <button
          type="button"
          className={`admin-subnav-tab ${detailTab === "projects" ? "active" : ""}`}
          onClick={() => setDetailTab("projects")}
        >
          Projects
          <span className="admin-subnav-count">{projects.length}</span>
        </button>
        <button
          type="button"
          className={`admin-subnav-tab ${detailTab === "activity" ? "active" : ""}`}
          onClick={() => setDetailTab("activity")}
        >
          Activity
          <span className="admin-subnav-count">{actTotal}</span>
        </button>
        <button
          type="button"
          className={`admin-subnav-tab ${detailTab === "security" ? "active" : ""}`}
          onClick={() => setDetailTab("security")}
        >
          Access &amp; Security
        </button>
      </nav>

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
            <div className="dash-panel-head">
              <h2>Account Details</h2>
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
      <section className="dash-panel" style={{ marginBottom: 20 }}>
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
              style={{ minWidth: 180 }}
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
                      <td style={{ maxWidth: 380, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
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
              <button
                type="button"
                className="sec-btn-outline"
                disabled={actPage <= 1 || actLoading}
                onClick={() => setActPage(1)}
              >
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

      {detailTab === "security" && (
        <section className="dash-panel">
          <div className="dash-panel-head">
            <h2>Access &amp; Security Controls</h2>
          </div>
          <div className="dash-panel-body" style={{ display: "grid", gap: 16 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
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
    </main>
  );
}
