import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  RiArrowRightUpLine,
  RiBugLine,
  RiFolder2Line,
  RiHistoryLine,
  RiLock2Line,
  RiRadarLine,
  RiShieldCheckLine,
  RiTeamLine,
  RiUserFollowLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  ButtonLink,
  ChartFrame,
  DataTableCard,
  DonutDistributionChart,
  HalfGaugeChart,
  KpiGrid,
  PageHeader,
  PageLoader,
  SegmentedSwitch,
  StackedSeverityBarChart,
  TrendAreaChart,
  type DonutSegment,
  type KpiItem,
} from "@/design-system";
import { api, type User } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { relativeTime } from "@/lib/scanDisplay";

type AdminDashboardData = {
  totals: {
    users: number;
    active: number;
    pending_approval: number;
    pending_verification: number;
    deactivated: number;
    suspended: number;
    rejected: number;
    admins: number;
    projects: number;
    scans: number;
    findings: number;
    active_sessions: number;
    blocked_ips: number;
    github_connections: number;
  };
  analytics: {
    activity_7d: Array<{ date: string; scans: number; signups: number; events: number }>;
    findings_by_severity: Record<string, number>;
    scans_by_status: Record<string, number>;
  };
  pending_approval: User[];
  recent_events: Array<{
    id: string;
    action: string;
    actor_user_id?: string | null;
    target_user_id?: string | null;
    created_at: string;
  }>;
};

/** Platform-wide admin control plane overview with real-time security telemetry charts. */
export function AdminDashboardPage() {
  useDocumentTitle("Admin Overview · VERITAS");
  const [data, setData] = useState<AdminDashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [chartTab, setChartTab] = useState<"trend" | "severity" | "accounts">("trend");

  useEffect(() => {
    api<AdminDashboardData>("/admin/dashboard")
      .then(setData)
      .catch((err: Error) => setError(err.message || "Could not load admin telemetry."));
  }, []);

  if (error) {
    return (
      <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-4 px-4 py-6 sm:px-6 lg:px-8">
        <AlertBanner tone="error">{error}</AlertBanner>
      </main>
    );
  }

  if (!data) {
    return <PageLoader label="Loading platform telemetry…" />;
  }

  const { totals, analytics, pending_approval, recent_events } = data;
  const sev = analytics.findings_by_severity;
  const totalFindings =
    (sev.critical || 0) + (sev.high || 0) + (sev.medium || 0) + (sev.low || 0) + (sev.info || 0);

  const kpis: KpiItem[] = [
    {
      label: "Total Accounts",
      value: totals.users,
      icon: RiTeamLine,
      delta: `${totals.active} active`,
      deltaTone: "success",
      subtitle: `${totals.admins} admins · ${totals.active_sessions} live sessions`,
      to: "/admin/directory",
    },
    {
      label: "Pending Approval",
      value: totals.pending_approval,
      icon: RiUserFollowLine,
      delta: totals.pending_approval > 0 ? "Action required" : "Clear",
      deltaTone: totals.pending_approval > 0 ? "high" : "success",
      subtitle: `${totals.pending_verification} unverified`,
      to: "/admin/directory?status=pending_approval",
    },
    {
      label: "Platform Scans",
      value: totals.scans,
      icon: RiRadarLine,
      delta: `${totals.projects} workspaces`,
      deltaTone: "low",
      subtitle: `${totals.findings} open+archived findings`,
      to: "/admin/audit",
    },
    {
      label: "Blocked / IPS Quarantines",
      value: totals.blocked_ips,
      icon: RiLock2Line,
      delta: totals.suspended > 0 ? `${totals.suspended} suspended` : "Nominal",
      deltaTone: totals.blocked_ips > 0 || totals.suspended > 0 ? "critical" : "success",
      subtitle: "Active IPS firewalls",
      to: "/admin/security",
    },
  ];

  const activityDates = analytics.activity_7d.map((d) => d.date.slice(5));
  const accountSlices: DonutSegment[] = [
    { key: "active", label: "Active", value: totals.active, color: "var(--status-ok-bar)" },
    { key: "pending", label: "Pending Approval", value: totals.pending_approval, color: "var(--sev-med-bar)" },
    { key: "verify", label: "Pending Verify", value: totals.pending_verification, color: "var(--sev-low-bar)" },
    { key: "suspended", label: "Suspended", value: totals.suspended + totals.deactivated, color: "var(--sev-crit-bar)" },
  ];

  const scanCompleted = analytics.scans_by_status.completed || 0;
  const scanSuccessPct = totals.scans > 0 ? Math.round((scanCompleted / totals.scans) * 100) : 100;

  return (
    <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title="Platform Control Plane"
        subtitle="Identity governance, scanner workload analytics, active IPS rules, and system audit telemetry."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ButtonLink variant="secondary" to="/admin/security" leadingIcon={RiShieldCheckLine}>
              Security &amp; IPS
            </ButtonLink>
            <ButtonLink variant="secondary" to="/admin/files" leadingIcon={RiFolder2Line}>
              File Manager
            </ButtonLink>
            <ButtonLink variant="primary" to="/admin/directory" leadingIcon={RiTeamLine}>
              User Directory
            </ButtonLink>
          </div>
        }
      />

      <KpiGrid items={kpis} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <ChartFrame
          calibrated
          title={
            chartTab === "trend"
              ? "7-Day Platform Telemetry"
              : chartTab === "severity"
                ? "Global Finding Severity Distribution"
                : "Account Lifecycle Breakdown"
          }
          subtitle="Platform-wide signups, repository scans, and audited security events."
          headline={chartTab === "severity" ? totalFindings : chartTab === "accounts" ? totals.users : totals.scans}
          className="xl:col-span-8"
          controls={
            <SegmentedSwitch
              ariaLabel="Platform telemetry mode"
              value={chartTab}
              onChange={setChartTab}
              items={[
                { id: "trend", label: "7d Activity" },
                { id: "severity", label: "Severities" },
                { id: "accounts", label: "Accounts" },
              ]}
            />
          }
        >
          {chartTab === "trend" ? (
            <TrendAreaChart
              categories={activityDates}
              height={230}
              series={[
                { name: "Scans", data: analytics.activity_7d.map((d) => d.scans) },
                { name: "Audit Events", data: analytics.activity_7d.map((d) => d.events) },
                { name: "Signups", data: analytics.activity_7d.map((d) => d.signups) },
              ]}
            />
          ) : chartTab === "severity" ? (
            <StackedSeverityBarChart
              height={230}
              distributed
              stacked={false}
              categories={["Critical", "High", "Medium", "Low", "Info"]}
              series={[
                {
                  name: "Findings",
                  data: [
                    sev.critical || 0,
                    sev.high || 0,
                    sev.medium || 0,
                    sev.low || 0,
                    sev.info || 0,
                  ],
                },
              ]}
            />
          ) : (
            <DonutDistributionChart
              segments={accountSlices}
              headline={totals.users}
              centerLabel="Accounts"
            />
          )}
        </ChartFrame>

        <ChartFrame
          calibrated
          title="Scan Completion Health"
          subtitle="Ratio of completed runs across platform."
          headline={`${scanSuccessPct}%`}
          delta={`${totals.github_connections} GitHub tokens`}
          deltaTone="ai"
          className="xl:col-span-4"
        >
          <HalfGaugeChart
            centerValue={`${scanSuccessPct}%`}
            centerLabel="Success Rate"
            slices={[
              { label: "Completed", value: analytics.scans_by_status.completed || 0, color: "var(--status-ok-bar)" },
              { label: "Running", value: (analytics.scans_by_status.running || 0) + (analytics.scans_by_status.queued || 0), color: "var(--sev-med-bar)" },
              { label: "Failed", value: analytics.scans_by_status.failed || 0, color: "var(--sev-crit-bar)" },
              { label: "Cancelled", value: analytics.scans_by_status.cancelled || 0, color: "var(--chart-track)" },
            ]}
          />
        </ChartFrame>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <DataTableCard
          kicker="Approval Queue"
          title={`${pending_approval.length} awaiting admin review`}
          controls={
            <ButtonLink to="/admin/directory?status=pending_approval" variant="ghost" size="xs" trailingIcon={RiArrowRightUpLine}>
              Manage queue
            </ButtonLink>
          }
        >
          {pending_approval.length === 0 ? (
            <div className="px-4 py-8 text-center text-[13px] text-[var(--text-muted)]">
              No pending signup requests.
            </div>
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Joined</th>
                  <th className="text-right">Review</th>
                </tr>
              </thead>
              <tbody>
                {pending_approval.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <div className="flex items-center gap-2.5">
                        <img
                          src={avatarUrl(u.avatar || "slate")}
                          alt=""
                          className="size-7 rounded-full border border-[var(--border-subtle)] object-cover"
                        />
                        <div>
                          <span className="block text-[13px] font-semibold text-[var(--text-primary)]">
                            {u.display_name}
                          </span>
                          <span className="font-mono text-[11.5px] text-[var(--text-muted)]">
                            {u.email}
                          </span>
                        </div>
                      </div>
                    </td>
                    <td className="text-[12px] text-[var(--text-secondary)]">
                      {relativeTime(u.created_at) || "—"}
                    </td>
                    <td className="text-right">
                      <Link
                        to={`/admin/directory/${u.id}`}
                        className="ss-btn ss-btn--secondary ss-btn--xs inline-flex items-center gap-1 no-underline"
                      >
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </DataTableCard>

        <DataTableCard
          kicker="Audit Stream"
          title="Recent system actions"
          controls={
            <ButtonLink to="/admin/audit" variant="ghost" size="xs" leadingIcon={RiHistoryLine} trailingIcon={RiArrowRightUpLine}>
              Full audit log
            </ButtonLink>
          }
        >
          {recent_events.length === 0 ? (
            <div className="px-4 py-8 text-center text-[13px] text-[var(--text-muted)]">
              No recent system events recorded.
            </div>
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Target</th>
                  <th className="text-right">When</th>
                </tr>
              </thead>
              <tbody>
                {recent_events.map((ev) => (
                  <tr key={ev.id}>
                    <td>
                      <Badge size="sm" tone="neutral" mono>
                        {ev.action}
                      </Badge>
                    </td>
                    <td className="font-mono text-[12px] text-[var(--text-secondary)]">
                      {ev.target_user_id ? (
                        <Link to={`/admin/directory/${ev.target_user_id}`} className="text-[var(--text-accent)] no-underline hover:underline">
                          {ev.target_user_id.slice(0, 8)}…
                        </Link>
                      ) : (
                        <span className="inline-flex items-center gap-1">
                          <RiBugLine className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
                          system
                        </span>
                      )}
                    </td>
                    <td className="text-right text-[12px] text-[var(--text-muted)] tabular-nums">
                      {relativeTime(ev.created_at) || "just now"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </DataTableCard>
      </div>
    </main>
  );
}
