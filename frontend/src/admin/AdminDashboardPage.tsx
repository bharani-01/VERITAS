import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import Chart from "react-apexcharts";
import type { ApexOptions } from "apexcharts";
import { LoadingMark } from "../components/LoadingMark";
import { api } from "../lib/api";
import type { User } from "../lib/api";
import { avatarUrl, formatStatus } from "../lib/avatars";
import { formatLocalDateTime } from "../lib/time";

type DashboardData = {
  totals: {
    users: number;
    active: number;
    pending_approval: number;
    pending_verification: number;
    deactivated: number;
    suspended?: number;
    rejected: number;
    admins: number;
    projects?: number;
    scans?: number;
    findings?: number;
    active_sessions?: number;
    blocked_ips?: number;
    github_connections?: number;
  };
  analytics?: {
    activity_7d: { date: string; scans: number; signups: number; events: number }[];
    findings_by_severity: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
    };
    scans_by_status: Record<string, number>;
  };
  pending_approval: User[];
  recent_events: {
    id: string;
    action: string;
    actor_user_id: string | null;
    target_user_id: string | null;
    created_at: string;
  }[];
};

function formatAction(action: string) {
  return action.replace(/_/g, " ");
}

/** Admin Executive Overview — identity, workspace, and security analytics. */
export function AdminDashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<DashboardData>("/admin/dashboard")
      .then(setData)
      .catch((err: Error) => setError(err.message));
  }, []);

  const activity7d = data?.analytics?.activity_7d || [];
  const sev = data?.analytics?.findings_by_severity || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

  const activityOptions: ApexOptions = useMemo(
    () => ({
      chart: { type: "area", toolbar: { show: false }, fontFamily: "inherit", zoom: { enabled: false } },
      stroke: { curve: "smooth", width: 2 },
      fill: { type: "gradient", gradient: { opacityFrom: 0.3, opacityTo: 0.04 } },
      dataLabels: { enabled: false },
      colors: ["#2563eb", "#059669", "#7c3aed"],
      xaxis: {
        categories: activity7d.map((d) => d.date.slice(5)),
        labels: { style: { colors: "#64748b", fontSize: "11px" } },
      },
      yaxis: { min: 0, labels: { style: { colors: "#64748b", fontSize: "11px" } } },
      legend: { position: "top", horizontalAlign: "right", fontSize: "12px" },
      grid: { borderColor: "#e2e8f0", strokeDashArray: 4 },
    }),
    [activity7d],
  );

  const activitySeries = useMemo(
    () => [
      { name: "Scans", data: activity7d.map((d) => d.scans) },
      { name: "Signups", data: activity7d.map((d) => d.signups) },
      { name: "Audit Events", data: activity7d.map((d) => d.events) },
    ],
    [activity7d],
  );

  const statusSeries = useMemo(() => {
    if (!data) return [0, 0, 0, 0, 0];
    return [
      data.totals.active || 0,
      data.totals.pending_approval || 0,
      data.totals.pending_verification || 0,
      data.totals.suspended || 0,
      (data.totals.deactivated || 0) + (data.totals.rejected || 0),
    ];
  }, [data]);

  const statusOptions: ApexOptions = useMemo(
    () => ({
      chart: { type: "donut", fontFamily: "inherit" },
      labels: ["Active", "Pending Approval", "Unverified", "Suspended", "Deactivated / Rejected"],
      colors: ["#059669", "#2563eb", "#d97706", "#dc2626", "#64748b"],
      legend: { position: "bottom", fontSize: "11px" },
      dataLabels: { enabled: false },
      plotOptions: { pie: { donut: { size: "65%" } } },
    }),
    [],
  );

  const severityOptions: ApexOptions = useMemo(
    () => ({
      chart: { type: "bar", toolbar: { show: false }, fontFamily: "inherit" },
      plotOptions: { bar: { horizontal: true, borderRadius: 4, distributed: true } },
      dataLabels: { enabled: true, style: { fontSize: "11px" } },
      colors: ["#991b1b", "#dc2626", "#d97706", "#2563eb", "#64748b"],
      xaxis: {
        categories: ["Critical", "High", "Medium", "Low", "Info"],
        labels: { style: { colors: "#64748b", fontSize: "11px" } },
      },
      yaxis: { labels: { style: { colors: "#334155", fontSize: "12px" } } },
      legend: { show: false },
      grid: { borderColor: "#e2e8f0", strokeDashArray: 4 },
    }),
    [],
  );

  const severitySeries = useMemo(
    () => [{ name: "Findings", data: [sev.critical, sev.high, sev.medium, sev.low, sev.info] }],
    [sev],
  );

  if (error) {
    return (
      <main className="admin-main">
        <div className="notice error" role="alert">
          {error}
        </div>
      </main>
    );
  }

  if (!data) {
    return (
      <main className="admin-main">
        <LoadingMark label="Loading overview…" />
      </main>
    );
  }

  const metrics = [
    { label: "Total accounts", value: data.totals.users, sub: `${data.totals.active} active` },
    {
      label: "Awaiting approval",
      value: data.totals.pending_approval,
      sub: `${data.totals.pending_verification} unverified`,
      emphasis: data.totals.pending_approval > 0,
    },
    { label: "Projects", value: data.totals.projects ?? 0, sub: `${data.totals.github_connections ?? 0} GitHub links` },
    { label: "Total scans", value: data.totals.scans ?? 0, sub: `${data.analytics?.scans_by_status?.completed ?? 0} completed` },
    { label: "Security findings", value: data.totals.findings ?? 0, sub: `${sev.critical + sev.high} critical/high` },
    { label: "Active sessions", value: data.totals.active_sessions ?? 0, sub: `${data.totals.blocked_ips ?? 0} blocked IPs` },
  ];

  return (
    <main className="admin-main">
      <header className="admin-header">
        <div>
          <div className="eyebrow">Executive Overview</div>
          <h1>Platform Analytics</h1>
          <p>Real-time identity health, scan throughput, security findings, and governance telemetry.</p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Link className="sec-btn-outline" to="/admin/security">
            Security &amp; Audit
          </Link>
          <Link className="sec-btn-outline" to="/admin/files">
            File Explorer
          </Link>
          <Link className="btn" to="/admin/directory">
            Manage users
          </Link>
        </div>
      </header>

      <section className="dash-metrics" aria-label="Platform metrics">
        {metrics.map((item) => (
          <div className={`dash-metric ${item.emphasis ? "emphasis" : ""}`} key={item.label}>
            <span>{item.label}</span>
            <strong>{item.value}</strong>
            <small style={{ color: "var(--muted)", fontSize: "0.75rem" }}>{item.sub}</small>
          </div>
        ))}
      </section>

      <section className="dash-charts-grid" aria-label="Analytics charts">
        <div className="dash-panel">
          <div className="dash-panel-head">
            <h2>7-Day Platform Activity</h2>
          </div>
          <div className="dash-panel-body">
            <Chart options={activityOptions} series={activitySeries} type="area" height={240} />
          </div>
        </div>

        <div className="dash-panel">
          <div className="dash-panel-head">
            <h2>Account Status</h2>
          </div>
          <div className="dash-panel-body">
            <Chart options={statusOptions} series={statusSeries} type="donut" height={240} />
          </div>
        </div>

        <div className="dash-panel">
          <div className="dash-panel-head">
            <h2>Findings by Severity</h2>
          </div>
          <div className="dash-panel-body">
            <Chart options={severityOptions} series={severitySeries} type="bar" height={240} />
          </div>
        </div>
      </section>

      <section className="dash-panels">
        <div className="dash-panel">
          <div className="dash-panel-head">
            <h2>Approval queue</h2>
            <Link to="/admin/directory?status=pending_approval">View all</Link>
          </div>
          <div className="dash-panel-body">
            {!data.pending_approval.length ? (
              <div className="empty-state compact">
                <strong>Queue clear</strong>
                No accounts are waiting for approval.
              </div>
            ) : (
              <ul className="dash-list">
                {data.pending_approval.map((user) => (
                  <li className="dash-list-row" key={user.id}>
                    <span className="user-avatar">
                      <img className="avatar-art" src={avatarUrl(user.avatar)} alt="" width={40} height={40} />
                    </span>
                    <span className="dash-list-main">
                      <Link to={`/admin/directory/${user.id}`} style={{ color: "inherit", textDecoration: "none" }}>
                        <b>{user.display_name}</b>
                      </Link>
                      <small>
                        @{user.username || "—"} · {user.email}
                      </small>
                    </span>
                    <span className={`badge ${user.status}`}>{formatStatus(user.status)}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="dash-panel">
          <div className="dash-panel-head">
            <h2>Recent governance &amp; security events</h2>
            <Link to="/admin/security?tab=events">Full audit log</Link>
          </div>
          <div className="dash-panel-body">
            {!data.recent_events.length ? (
              <div className="empty-state compact">
                <strong>No events yet</strong>
                Audit activity will appear here.
              </div>
            ) : (
              <ul className="dash-list">
                {data.recent_events.map((event) => (
                  <li key={event.id}>
                    <div className="dash-list-main">
                      <div className="dash-list-top">
                        <b>{formatAction(event.action)}</b>
                      </div>
                      <small>{formatLocalDateTime(event.created_at)}</small>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      <section className="dash-footnote">
        <span>
          {data.totals.admins} administrator{data.totals.admins === 1 ? "" : "s"} · {data.totals.suspended ?? 0} suspended ·{" "}
          {data.totals.deactivated} deactivated · {data.totals.rejected} rejected · {data.totals.projects ?? 0} projects ·{" "}
          {data.totals.scans ?? 0} scans · {data.totals.github_connections ?? 0} GitHub links
        </span>
      </section>
    </main>
  );
}
