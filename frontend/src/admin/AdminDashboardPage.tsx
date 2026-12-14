import { useEffect, useMemo, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import Chart from "react-apexcharts";
import type { ApexOptions } from "apexcharts";
import {
  RiAlertLine,
  RiBugLine,
  RiFolder3Line,
  RiFolderShield2Line,
  RiGroupLine,
  RiPulseLine,
  RiRadarLine,
  RiShieldCheckLine,
  RiShieldKeyholeLine,
  RiUserFollowLine,
  RiUserLine,
} from "@remixicon/react";
import { LoadingMark } from "../components/LoadingMark";
import { BuiButtonLink } from "../components/boardui/Button";
import { Chip } from "../components/boardui/Chip";
import {
  BuiChartCard,
  BuiFunnelCard,
  BuiHalfGaugeCard,
  BuiPageHeader,
  BuiStatRow,
  BuiTabbedProgressCard,
  BuiTableCard,
  type BuiStatItem,
} from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import { useThemeMode } from "../lib/theme";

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
};

type ShellContext = { onOpenMobileNav?: () => void };

/** Admin Executive Overview — BoardUI Marketing-themed platform analytics. */
export function AdminDashboardPage() {
  const ctx = useOutletContext<ShellContext | undefined>();
  const themeMode = useThemeMode();
  const isDark = themeMode === "dark";

  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<DashboardData>("/admin/dashboard")
      .then(setData)
      .catch((err: Error) => setError(err.message));
  }, []);

  const activity7d = data?.analytics?.activity_7d || [];
  const sev = data?.analytics?.findings_by_severity || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const scansByStatus = data?.analytics?.scans_by_status || {};

  const axisColor = isDark ? "#737373" : "#a3a3a3";
  const gridColor = isDark ? "#262626" : "#ebebeb";

  const activityOptions: ApexOptions = useMemo(
    () => ({
      chart: { type: "area", toolbar: { show: false }, fontFamily: "inherit", zoom: { enabled: false }, background: "transparent" },
      theme: { mode: isDark ? "dark" : "light" },
      stroke: { curve: "smooth", width: 2 },
      fill: { type: "gradient", gradient: { opacityFrom: 0.28, opacityTo: 0.03 } },
      dataLabels: { enabled: false },
      colors: ["#3392ff", "#10b981", "#a855f7"],
      xaxis: {
        categories: activity7d.map((d) => d.date.slice(5)),
        labels: { style: { colors: axisColor, fontSize: "11px" } },
        axisBorder: { show: false },
        axisTicks: { show: false },
      },
      yaxis: { min: 0, labels: { style: { colors: axisColor, fontSize: "11px" } } },
      legend: { position: "top", horizontalAlign: "right", fontSize: "12px", labels: { colors: isDark ? "#a3a3a3" : "#525252" } },
      grid: { borderColor: gridColor, strokeDashArray: 4 },
      tooltip: { theme: isDark ? "dark" : "light" },
    }),
    [activity7d, isDark, axisColor, gridColor],
  );

  const activitySeries = useMemo(
    () => [
      { name: "Scans", data: activity7d.map((d) => d.scans) },
      { name: "Signups", data: activity7d.map((d) => d.signups) },
      { name: "Audit Events", data: activity7d.map((d) => d.events) },
    ],
    [activity7d],
  );

  const severityOptions: ApexOptions = useMemo(
    () => ({
      chart: { type: "bar", toolbar: { show: false }, fontFamily: "inherit", background: "transparent" },
      theme: { mode: isDark ? "dark" : "light" },
      plotOptions: { bar: { horizontal: true, borderRadius: 6, distributed: true, barHeight: "55%" } },
      dataLabels: { enabled: true, style: { fontSize: "11px" } },
      colors: ["#f43f5e", "#f97316", "#eab308", "#38bdf8", "#a3a3a3"],
      xaxis: {
        categories: ["Critical", "High", "Medium", "Low", "Info"],
        labels: { style: { colors: axisColor, fontSize: "11px" } },
      },
      yaxis: { labels: { style: { colors: isDark ? "#d4d4d4" : "#404040", fontSize: "12px" } } },
      legend: { show: false },
      grid: { borderColor: gridColor, strokeDashArray: 4 },
      tooltip: { theme: isDark ? "dark" : "light" },
    }),
    [isDark, axisColor, gridColor],
  );

  const severitySeries = useMemo(
    () => [{ name: "Findings", data: [sev.critical, sev.high, sev.medium, sev.low, sev.info] }],
    [sev],
  );

  if (error) {
    return (
      <main className="mx-auto w-full max-w-[1300px] px-4 py-6 sm:px-6">
        <div className="rounded-2xl border border-border-error-default bg-background-tertiary-error p-4 text-body-medium text-text-error-primary" role="alert">
          {error}
        </div>
      </main>
    );
  }

  if (!data) {
    return (
      <main className="mx-auto w-full max-w-[1300px] px-4 py-6 sm:px-6">
        <LoadingMark label="Loading overview…" />
      </main>
    );
  }

  const total7dScans = activity7d.reduce((a, d) => a + d.scans, 0);
  const total7dSignups = activity7d.reduce((a, d) => a + d.signups, 0);
  const total7dEvents = activity7d.reduce((a, d) => a + d.events, 0);
  const totalSev = sev.critical + sev.high + sev.medium + sev.low + sev.info;
  const maxSev = Math.max(1, sev.critical, sev.high, sev.medium, sev.low, sev.info);
  const statusEntries = Object.entries(scansByStatus);
  const maxStatusCount = Math.max(1, ...statusEntries.map(([, v]) => Number(v || 0)));

  const statItems: BuiStatItem[] = [
    {
      label: "Total accounts",
      value: data.totals.users,
      delta: `${data.totals.active} active`,
      deltaColor: "lime",
      icon: RiGroupLine,
      to: "/admin/directory",
      subtitle: `${data.totals.admins} admins`,
    },
    {
      label: "Awaiting approval",
      value: data.totals.pending_approval,
      delta: data.totals.pending_approval > 0 ? "Review queue" : "All reviewed",
      deltaColor: data.totals.pending_approval > 0 ? "yellow" : "lime",
      icon: RiUserFollowLine,
      to: "/admin/directory?status=pending_approval",
      subtitle: `${data.totals.pending_verification} unverified`,
    },
    {
      label: "Workspace projects",
      value: data.totals.projects ?? 0,
      delta: `${data.totals.github_connections ?? 0} GitHub`,
      deltaColor: "blue",
      icon: RiFolderShield2Line,
      subtitle: "Linked repos",
    },
    {
      label: "Total scans",
      value: data.totals.scans ?? 0,
      delta: `${scansByStatus.completed ?? 0} completed`,
      deltaColor: "cyan",
      icon: RiRadarLine,
      subtitle: `${total7dScans} last 7d`,
    },
    {
      label: "Security findings",
      value: data.totals.findings ?? totalSev,
      delta: `${sev.critical + sev.high} crit/high`,
      deltaColor: sev.critical + sev.high > 0 ? "rose" : "lime",
      icon: RiBugLine,
      subtitle: "All scans",
    },
    {
      label: "Active sessions",
      value: data.totals.active_sessions ?? 0,
      delta: `${data.totals.blocked_ips ?? 0} blocked IPs`,
      deltaColor: (data.totals.blocked_ips ?? 0) > 0 ? "orange" : "neutral",
      icon: RiShieldKeyholeLine,
      to: "/admin/security",
      subtitle: "Live auth",
    },
  ];

  const inactiveCount = (data.totals.deactivated || 0) + (data.totals.rejected || 0) + (data.totals.suspended || 0);
  const activeSharePct = data.totals.users > 0 ? `${Math.round((data.totals.active / data.totals.users) * 100)}%` : "0%";

  return (
    <main className="mx-auto flex w-full max-w-[1300px] flex-col gap-4 px-3 py-4 sm:px-6 sm:pt-6">
      <BuiPageHeader
        onOpenMobileNav={ctx?.onOpenMobileNav}
        breadcrumbs={[
          { label: "VERITAS", avatarText: "V", to: "/admin/" },
          { label: "Admin", to: "/admin/directory" },
          { label: "Platform Analytics", icon: RiShieldCheckLine },
        ]}
        title="Platform Analytics"
        subtitle="Real-time identity health, scan throughput, security findings, and governance telemetry."
        actions={
          <>
            <BuiButtonLink variant="secondary" to="/admin/security" leadingIcon={RiShieldKeyholeLine}>
              Security &amp; Audit
            </BuiButtonLink>
            <BuiButtonLink variant="secondary" to="/admin/files" leadingIcon={RiFolder3Line}>
              File Explorer
            </BuiButtonLink>
            <BuiButtonLink variant="primary" to="/admin/directory" leadingIcon={RiGroupLine}>
              Manage users
            </BuiButtonLink>
          </>
        }
      />

      {/* Row 1: 6 KPI Cards in balanced 3-col desktop grid */}
      <BuiStatRow items={statItems} className="lg:grid-cols-3" />

      {/* Row 2: 3-Column Bento Grid */}
      <section className="grid w-full grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3" aria-label="Governance breakdown">
        <BuiFunnelCard
          title="Identity & workspace adoption"
          headline={data.totals.users}
          delta={activeSharePct}
          deltaColor="lime"
          periodLabel="Platform total"
          stages={[
            { label: "Registered", value: data.totals.users, color: "var(--color-chart-6)" },
            { label: "Active", value: data.totals.active, color: "var(--color-chart-7)" },
            { label: "GitHub links", value: data.totals.github_connections ?? 0, color: "var(--color-chart-5)" },
            { label: "Projects", value: data.totals.projects ?? 0, color: "var(--color-chart-1)" },
          ]}
        />

        <BuiHalfGaugeCard
          title="Account status distribution"
          headline={data.totals.users}
          delta={`${data.totals.active} active`}
          deltaColor="lime"
          periodLabel="Directory"
          centerValue={activeSharePct}
          centerLabel="Active accounts"
          slices={[
            { label: "Active", value: data.totals.active || 0, color: "#10b981" },
            { label: "Pending", value: data.totals.pending_approval || 0, color: "#3392ff" },
            { label: "Unverified", value: data.totals.pending_verification || 0, color: "#eab308" },
            { label: "Restricted", value: inactiveCount, color: "#f43f5e" },
          ]}
        />

        <BuiTabbedProgressCard
          className="md:col-span-2 xl:col-span-1"
          tabs={[
            {
              key: "severity",
              label: "Findings",
              metricHeader: "Count",
              rows: [
                { id: "crit", label: "Critical", value: sev.critical, displayValue: String(sev.critical), percent: (sev.critical / maxSev) * 100, icon: RiAlertLine, tint: "var(--color-status-rose-background)" },
                { id: "high", label: "High", value: sev.high, displayValue: String(sev.high), percent: (sev.high / maxSev) * 100, icon: RiAlertLine, tint: "var(--color-status-orange-background)" },
                { id: "med", label: "Medium", value: sev.medium, displayValue: String(sev.medium), percent: (sev.medium / maxSev) * 100, icon: RiBugLine, tint: "var(--color-status-yellow-background)" },
                { id: "low", label: "Low", value: sev.low, displayValue: String(sev.low), percent: (sev.low / maxSev) * 100, icon: RiBugLine, tint: "var(--color-status-blue-background)" },
                { id: "info", label: "Info", value: sev.info, displayValue: String(sev.info), percent: (sev.info / maxSev) * 100, icon: RiPulseLine, tint: "var(--color-background-tertiary-default)" },
              ],
            },
            {
              key: "scans",
              label: "Scan states",
              metricHeader: "Runs",
              rows: statusEntries.map(([st, count]) => ({
                id: st,
                label: st.replace(/_/g, " "),
                value: Number(count || 0),
                displayValue: String(count || 0),
                percent: (Number(count || 0) / maxStatusCount) * 100,
                icon: RiRadarLine,
                tint: "var(--color-accent-100)",
              })),
            },
          ]}
        />
      </section>

      {/* Row 3: 2-Column Deep Charts */}
      <section className="grid w-full grid-cols-1 gap-4 lg:grid-cols-2" aria-label="Platform analytics charts">
        <BuiChartCard
          title="7-day platform activity"
          headline={total7dScans + total7dEvents}
          delta={`${total7dScans} scans`}
          deltaColor="blue"
          controls={
            <span className="inline-flex h-8 items-center rounded-2lg border border-border-button-default bg-background-primary-default px-2.5 text-caption-1-medium text-text-secondary shadow-xs">
              Last 7 days
            </span>
          }
          tiles={[
            { label: "Scans", value: total7dScans, color: "#3392ff" },
            { label: "Signups", value: total7dSignups, color: "#10b981" },
            { label: "Audit events", value: total7dEvents, color: "#a855f7" },
          ]}
        >
          <Chart options={activityOptions} series={activitySeries} type="area" height={230} />
        </BuiChartCard>

        <BuiChartCard
          title="Findings by severity"
          headline={totalSev}
          delta={`${sev.critical + sev.high} high+`}
          deltaColor={sev.critical + sev.high > 0 ? "rose" : "lime"}
          controls={
            <Link
              to="/admin/security"
              className="inline-flex h-8 items-center rounded-2lg border border-border-button-default bg-background-primary-default px-2.5 text-body-medium text-text-primary no-underline shadow-xs hover:bg-background-primary-hover"
            >
              Inspect telemetry
            </Link>
          }
          tiles={[
            { label: "Critical & High", value: sev.critical + sev.high, color: "#f43f5e" },
            { label: "Medium", value: sev.medium, color: "#eab308" },
            { label: "Low & Info", value: sev.low + sev.info, color: "#38bdf8" },
          ]}
        >
          <Chart options={severityOptions} series={severitySeries} type="bar" height={230} />
        </BuiChartCard>
      </section>

      {/* Row 4: Daily Telemetry Table */}
      <BuiTableCard
        kicker="Daily breakdown"
        totalLabel={`${activity7d.length} days recorded`}
        controls={
          <Link
            to="/admin/audit"
            className="inline-flex h-9 items-center rounded-2lg border border-border-button-default bg-background-primary-default px-3 text-body-medium text-text-primary no-underline shadow-xs hover:bg-background-primary-hover"
          >
            Open full audit log
          </Link>
        }
      >
        <table className="w-full min-w-[600px] border-collapse text-start">
          <thead>
            <tr className="border-y border-separator-border bg-background-secondary-default">
              <th className="px-4 py-2.5 text-start text-body-medium text-text-tertiary">Date</th>
              <th className="px-3 py-2.5 text-start text-body-medium text-text-tertiary">Scans run</th>
              <th className="px-3 py-2.5 text-start text-body-medium text-text-tertiary">New signups</th>
              <th className="px-4 py-2.5 text-start text-body-medium text-text-tertiary">Audit events</th>
            </tr>
          </thead>
          <tbody>
            {!activity7d.length ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-body-regular text-text-tertiary">
                  No 7-day telemetry data available yet.
                </td>
              </tr>
            ) : (
              activity7d.map((row) => (
                <tr key={row.date} className="border-b border-separator-border last:border-b-0 hover:bg-background-primary-hover/50">
                  <td className="px-4 py-3 text-body-medium text-text-primary">
                    <span className="inline-flex items-center gap-2">
                      <span className="flex size-7 items-center justify-center rounded-lg bg-background-tertiary-default text-foreground-icon-secondary">
                        <RiUserLine className="size-3.5" aria-hidden />
                      </span>
                      {row.date}
                    </span>
                  </td>
                  <td className="px-3 py-3">
                    <Chip color="blue">{row.scans}</Chip>
                  </td>
                  <td className="px-3 py-3">
                    <Chip color={row.signups > 0 ? "lime" : "neutral"}>{row.signups}</Chip>
                  </td>
                  <td className="px-4 py-3">
                    <Chip color="purple">{row.events}</Chip>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </BuiTableCard>
    </main>
  );
}
