import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useOutletContext } from "react-router-dom";
import Chart from "react-apexcharts";
import type { ApexOptions } from "apexcharts";
import {
  RiAddLine,
  RiAlertLine,
  RiArrowLeftSLine,
  RiArrowRightSLine,
  RiArrowRightUpLine,
  RiBugLine,
  RiCheckDoubleLine,
  RiFolderShield2Line,
  RiGitCommitLine,
  RiGithubFill,
  RiRadarLine,
  RiTerminalBoxLine,
} from "@remixicon/react";
import { LoadingMark } from "../components/LoadingMark";
import { BuiButtonLink } from "../components/boardui/Button";
import { Chip, StatusDot } from "../components/boardui/Chip";
import {
  BuiChartCard,
  BuiFlowFunnelCard,
  BuiFunnelCard,
  BuiHalfGaugeCard,
  BuiPageHeader,
  BuiRingChartCard,
  BuiSearchPill,
  BuiStatRow,
  BuiTabbedProgressCard,
  BuiTableCard,
  type BuiStatItem,
} from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import { formatStatus } from "../lib/avatars";
import { scanHeadline, shortCommit } from "../lib/scanDisplay";
import { useThemeMode } from "../lib/theme";
import { formatLocalDateTime } from "../lib/time";
import type { WorkspaceDashboard } from "../lib/workspace";

type ShellContext = { onOpenMobileNav?: () => void };

const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const;
const SEV_COLORS = ["#f43f5e", "#f97316", "#eab308", "#38bdf8", "#a3a3a3"];
const SEV_LABELS = ["Critical", "High", "Medium", "Low", "Info"];

const PAGE_SIZE = 6;

function statusTone(status: string): "green" | "yellow" | "indigo" | "rose" | "neutral" {
  const s = status.toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "indigo";
}

/** User home — BoardUI Marketing-themed security overview & telemetry. */
export function UserDashboardPage() {
  const { onOpenMobileNav } = useOutletContext<ShellContext>();
  const navigate = useNavigate();
  const themeMode = useThemeMode();
  const isDark = themeMode === "dark";

  const [data, setData] = useState<WorkspaceDashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scope, setScope] = useState<"all" | string>("all");

  // Data table filters
  const [tableQuery, setTableQuery] = useState("");
  const [tableStatus, setTableStatus] = useState("all");
  const [tableProject, setTableProject] = useState("all");
  const [tablePage, setTablePage] = useState(1);

  useEffect(() => {
    api<WorkspaceDashboard>("/workspace/dashboard")
      .then(setData)
      .catch((err: Error) => setError(err.message));
  }, []);

  const charts = data?.charts;
  const allRuns = charts?.runs || [];

  const projectOptions = useMemo(() => {
    const fromProjects = (data?.projects || []).map((p) => ({ id: p.id, name: p.name }));
    const seen = new Set(fromProjects.map((p) => p.id));
    for (const run of allRuns) {
      if (run.project_id && !seen.has(run.project_id)) {
        seen.add(run.project_id);
        fromProjects.push({ id: run.project_id, name: run.project_name || "Project" });
      }
    }
    return fromProjects;
  }, [data?.projects, allRuns]);

  useEffect(() => {
    if (scope === "all") return;
    if (!projectOptions.some((p) => p.id === scope)) {
      setScope("all");
    }
  }, [scope, projectOptions]);

  const runs = useMemo(() => {
    const filtered = scope === "all" ? allRuns : allRuns.filter((r) => r.project_id === scope);
    return filtered.length > 16 ? filtered.slice(-16) : filtered;
  }, [allRuns, scope]);

  const runCategories = useMemo(
    () =>
      runs.map((r) => {
        const when = r.created_at ? formatLocalDateTime(r.created_at).split(",")[0] : "";
        const base = r.label || when || "run";
        if (scope === "all" && r.project_name) {
          return `${base} · ${r.project_name}`;
        }
        return base;
      }),
    [runs, scope],
  );

  const runSeries = useMemo(
    () =>
      SEV_ORDER.map((sev, i) => ({
        name: SEV_LABELS[i],
        data: runs.map((r) => Number(r.by_severity?.[sev] || 0)),
      })),
    [runs],
  );

  const axisTextColor = isDark ? "#737373" : "#a3a3a3";
  const gridBorderColor = isDark ? "#262626" : "#ebebeb";

  const runOptions: ApexOptions = useMemo(
    () => ({
      chart: {
        type: "area",
        toolbar: { show: false },
        fontFamily: "inherit",
        animations: { enabled: true },
        background: "transparent",
        zoom: { enabled: false },
      },
      theme: { mode: isDark ? "dark" : "light" },
      colors: [...SEV_COLORS],
      stroke: { curve: "smooth", width: 2.25 },
      fill: { type: "gradient", gradient: { opacityFrom: 0.22, opacityTo: 0.01 } },
      markers: {
        size: runs.length <= 6 ? 3.5 : 0,
        strokeWidth: 0,
        hover: { size: 6 },
      },
      dataLabels: { enabled: false },
      legend: {
        position: "top",
        horizontalAlign: "left",
        fontSize: "12px",
        labels: { colors: isDark ? "#a3a3a3" : "#525252" },
        markers: { size: 5 },
        itemMargin: { horizontal: 10 },
      },
      grid: {
        borderColor: gridBorderColor,
        strokeDashArray: 4,
        xaxis: { lines: { show: false } },
        padding: { left: 4, right: 8, top: 0, bottom: 0 },
      },
      xaxis: {
        categories: runCategories,
        labels: {
          rotate: runs.length > 6 ? -24 : 0,
          style: { colors: axisTextColor, fontSize: "11px" },
          trim: true,
          hideOverlappingLabels: true,
        },
        axisBorder: { show: false },
        axisTicks: { show: false },
      },
      yaxis: {
        min: 0,
        forceNiceScale: true,
        labels: {
          style: { colors: axisTextColor, fontSize: "11px" },
          formatter: (v) => String(Math.round(v)),
        },
      },
      tooltip: { theme: isDark ? "dark" : "light" },
    }),
    [runCategories, runs.length, isDark, axisTextColor, gridBorderColor],
  );

  const openSev = useMemo(() => {
    if (scope === "all") return charts?.open_by_severity || {};
    return charts?.open_by_severity_by_project?.[scope] || {};
  }, [charts?.open_by_severity, charts?.open_by_severity_by_project, scope]);

  const openTotals = useMemo(() => {
    const critical = Number(openSev.critical || 0);
    const high = Number(openSev.high || 0);
    const medium = Number(openSev.medium || 0);
    const low = Number(openSev.low || 0);
    const info = Number(openSev.info || 0);
    const total = critical + high + medium + low + info;
    return { critical, high, medium, low, info, total };
  }, [openSev]);

  const runTotalsBySev = useMemo(() => {
    let critHigh = 0;
    let med = 0;
    let lowInfo = 0;
    for (const r of runs) {
      critHigh += Number(r.by_severity?.critical || 0) + Number(r.by_severity?.high || 0);
      med += Number(r.by_severity?.medium || 0);
      lowInfo += Number(r.by_severity?.low || 0) + Number(r.by_severity?.info || 0);
    }
    return { critHigh, med, lowInfo, total: critHigh + med + lowInfo };
  }, [runs]);

  const singleRun = runs.length === 1 ? runs[0] : null;
  const isSingleRun = runs.length === 1;

  const velocitySeries = useMemo(
    () => [
      {
        name: "Critical & High",
        data: runs.map((r) => Number(r.by_severity?.critical || 0) + Number(r.by_severity?.high || 0)),
      },
      {
        name: "Medium",
        data: runs.map((r) => Number(r.by_severity?.medium || 0)),
      },
      {
        name: "Low & Info",
        data: runs.map((r) => Number(r.by_severity?.low || 0) + Number(r.by_severity?.info || 0)),
      },
    ],
    [runs],
  );

  const velocityOptions: ApexOptions = useMemo(
    () => ({
      chart: {
        type: "area",
        toolbar: { show: false },
        fontFamily: "inherit",
        background: "transparent",
        zoom: { enabled: false },
      },
      theme: { mode: isDark ? "dark" : "light" },
      colors: ["#f43f5e", "#eab308", "#38bdf8"],
      stroke: { curve: "smooth", width: 2 },
      markers: { size: runs.length <= 6 ? 4 : 0, strokeWidth: 0, hover: { size: 6 } },
      fill: { type: "gradient", gradient: { opacityFrom: 0.28, opacityTo: 0.02 } },
      dataLabels: { enabled: false },
      legend: { show: false },
      grid: { borderColor: gridBorderColor, strokeDashArray: 4, xaxis: { lines: { show: false } } },
      xaxis: {
        categories: runCategories,
        labels: {
          style: { colors: axisTextColor, fontSize: "11px" },
          trim: true,
          hideOverlappingLabels: true,
        },
        axisBorder: { show: false },
        axisTicks: { show: false },
      },
      yaxis: {
        min: 0,
        forceNiceScale: true,
        labels: {
          style: { colors: axisTextColor, fontSize: "11px" },
          formatter: (v) => String(Math.round(v)),
        },
      },
      tooltip: { theme: isDark ? "dark" : "light" },
    }),
    [runCategories, runs.length, isDark, axisTextColor, gridBorderColor],
  );

  const filteredScans = useMemo(() => {
    const scans = data?.recent_scans || [];
    const q = tableQuery.trim().toLowerCase();
    return scans.filter((scan) => {
      if (tableStatus !== "all" && scan.status.toLowerCase() !== tableStatus) return false;
      if (tableProject !== "all" && scan.project_id !== tableProject) return false;
      if (!q) return true;
      return (
        scanHeadline(scan).toLowerCase().includes(q) ||
        (scan.project_name || "").toLowerCase().includes(q) ||
        (scan.target || "").toLowerCase().includes(q) ||
        (scan.commit_sha || "").toLowerCase().includes(q)
      );
    });
  }, [data?.recent_scans, tableQuery, tableStatus, tableProject]);

  const totalPages = Math.max(1, Math.ceil(filteredScans.length / PAGE_SIZE));
  const safePage = Math.min(tablePage, totalPages);
  const pagedScans = filteredScans.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  useEffect(() => {
    setTablePage(1);
  }, [tableQuery, tableStatus, tableProject]);

  if (error) {
    return (
      <main className="w-full px-4 py-4 sm:px-6 lg:px-7">
        <div className="rounded-xl border border-border-error-default bg-background-tertiary-error p-4 text-body-medium text-text-error-primary" role="alert">
          {error}
        </div>
      </main>
    );
  }

  if (!data) {
    return (
      <main className="w-full px-4 py-4 sm:px-6 lg:px-7">
        <LoadingMark label="Loading workspace…" />
      </main>
    );
  }

  const openFindings = data.totals.open_findings ?? 0;
  const needsGithub = data.github.configured && !data.github.connected;
  const needsProject = data.totals.projects === 0;
  const showSetup = needsGithub || needsProject;
  const recentScans = data.recent_scans;
  const projects = data.projects;

  const completedScans = recentScans.filter((s) => s.status === "completed").length;
  const cleanScans = recentScans.filter((s) => s.status === "completed" && (s.summary?.findings_count ?? 0) === 0).length;
  const activeScans = recentScans.filter((s) => s.status === "running" || s.status === "queued").length;

  const statItems: BuiStatItem[] = [
    {
      label: "Active projects",
      value: data.totals.projects,
      delta: data.github.connected ? "GitHub synced" : "Local",
      deltaColor: data.github.connected ? "blue" : "neutral",
      icon: RiFolderShield2Line,
      to: "/user/projects",
    },
    {
      label: "Scans this week",
      value: data.totals.scans_this_week,
      delta: activeScans > 0 ? `${activeScans} live` : `${completedScans} done`,
      deltaColor: activeScans > 0 ? "cyan" : "lime",
      icon: RiRadarLine,
      to: "/user/projects",
    },
    {
      label: "Open findings",
      value: openFindings,
      delta: openFindings === 0 ? "All clear" : `${openTotals.critical + openTotals.high} high+`,
      deltaColor: openFindings === 0 ? "lime" : "rose",
      icon: RiBugLine,
      to: recentScans[0]
        ? `/user/projects/${recentScans[0].project_id}/scans/${recentScans[0].id}`
        : "/user/projects",
    },
    {
      label: "GitHub connection",
      value: data.github.connected ? `@${data.github.github_login}` : data.github.configured ? "Disconnected" : "Unconfigured",
      delta: data.github.connected ? "Active" : "Connect",
      deltaColor: data.github.connected ? "lime" : "yellow",
      icon: RiGithubFill,
      to: "/user/projects/new",
    },
  ];

  // Tabbed breakdown data
  const scanCountByProject = new Map<string, number>();
  for (const s of recentScans) {
    scanCountByProject.set(s.project_id, (scanCountByProject.get(s.project_id) || 0) + 1);
  }
  const maxProjScans = Math.max(1, ...projects.map((p) => scanCountByProject.get(p.id) || 0));
  const maxOpenSev = Math.max(1, openTotals.critical, openTotals.high, openTotals.medium, openTotals.low, openTotals.info);

  const scopeLabel =
    scope === "all" ? "All projects" : projectOptions.find((p) => p.id === scope)?.name || "Project";

  const dominantPct =
    openTotals.total > 0
      ? `${Math.round((Math.max(openTotals.critical, openTotals.high, openTotals.medium, openTotals.low + openTotals.info) / openTotals.total) * 100)}%`
      : "0%";

  return (
    <main className="flex w-full flex-col gap-3.5 px-4 py-4 sm:px-6 lg:px-7">
      <BuiPageHeader
        onOpenMobileNav={onOpenMobileNav}
        title="Security Overview"
        actions={
          <>
            <BuiButtonLink variant="secondary" to="/user/projects" leadingIcon={RiFolderShield2Line}>
              Projects
            </BuiButtonLink>
            <BuiButtonLink variant="primary" to="/user/projects/new" leadingIcon={RiAddLine}>
              New project
            </BuiButtonLink>
          </>
        }
      />

      {/* Row 1: 4 Marketing-style KPI Stat Cards */}
      <BuiStatRow items={statItems} />

      {/* Compact single-strip setup prompt when onboarding incomplete */}
      {showSetup && (
        <section
          aria-label="Get started"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-separator-border bg-background-secondary-default px-4 py-2.5"
        >
          <span className="text-body-medium text-text-primary">
            {needsGithub ? "Connect GitHub to import repositories and enable push scans." : "Create your first project to launch a security scan."}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            {needsGithub && (
              <BuiButtonLink variant="secondary" size="small" to="/user/projects/new">
                Connect GitHub
              </BuiButtonLink>
            )}
            {needsProject && (
              <BuiButtonLink variant="primary" size="small" to="/user/projects/new">
                New project
              </BuiButtonLink>
            )}
          </div>
        </section>
      )}

      {/* Row 2: 3-Column Bento Grid */}
      <section className="grid w-full grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 items-stretch" aria-label="Security breakdown">
        <BuiFunnelCard
          title="Scan pipeline"
          headline={recentScans.length}
          delta={`${completedScans} done`}
          deltaColor={completedScans > 0 ? "lime" : "neutral"}
          periodLabel="Recent"
          stages={[
            { label: "Total runs", value: recentScans.length, color: "var(--color-chart-6)" },
            { label: "Completed", value: completedScans, color: "var(--color-chart-1)" },
            { label: "Clean pass", value: cleanScans, color: "var(--color-chart-7)" },
            { label: "Open issues", value: openFindings, color: "var(--color-chart-3)" },
          ]}
        />

        <BuiHalfGaugeCard
          title="Open exposure"
          headline={openTotals.total}
          delta={openTotals.critical > 0 ? `${openTotals.critical} critical` : "No critical"}
          deltaColor={openTotals.critical > 0 ? "rose" : "lime"}
          periodLabel={scopeLabel}
          centerValue={dominantPct}
          centerLabel={openTotals.total > 0 ? "Top share" : "Clean"}
          slices={[
            { label: "Critical", value: openTotals.critical, color: "#f43f5e" },
            { label: "High", value: openTotals.high, color: "#f97316" },
            { label: "Medium", value: openTotals.medium, color: "#eab308" },
            { label: "Low", value: openTotals.low + openTotals.info, color: "#38bdf8" },
          ]}
        />

        <BuiTabbedProgressCard
          className="md:col-span-2 xl:col-span-1"
          defaultTab={projects.length >= 3 ? "projects" : "severity"}
          footer={
            <div className="flex items-center justify-between gap-2 text-caption-1-medium text-text-secondary">
              <span>
                {projects.length} repo{projects.length === 1 ? "" : "s"} · {recentScans.length} run{recentScans.length === 1 ? "" : "s"}
              </span>
              <Link to="/user/projects" className="inline-flex items-center gap-1 font-medium text-accent-600 no-underline hover:underline">
                View projects
                <RiArrowRightSLine className="size-3.5" aria-hidden />
              </Link>
            </div>
          }
          tabs={[
            {
              key: "projects",
              label: "Projects",
              metricHeader: "Scans",
              rows: projects.slice(0, 6).map((p) => {
                const count = scanCountByProject.get(p.id) || 0;
                return {
                  id: p.id,
                  label: p.name,
                  value: count,
                  displayValue: `${count} run${count === 1 ? "" : "s"}`,
                  percent: (count / maxProjScans) * 100,
                  icon: RiFolderShield2Line,
                  tint: "var(--color-accent-100)",
                  to: `/user/projects/${p.id}`,
                };
              }),
            },
            {
              key: "severity",
              label: "Severity",
              metricHeader: "Open",
              rows: [
                {
                  id: "crit",
                  label: "Critical",
                  value: openTotals.critical,
                  displayValue: String(openTotals.critical),
                  percent: (openTotals.critical / maxOpenSev) * 100,
                  icon: RiAlertLine,
                  tint: "var(--color-status-rose-background)",
                },
                {
                  id: "high",
                  label: "High",
                  value: openTotals.high,
                  displayValue: String(openTotals.high),
                  percent: (openTotals.high / maxOpenSev) * 100,
                  icon: RiAlertLine,
                  tint: "var(--color-status-orange-background)",
                },
                {
                  id: "med",
                  label: "Medium",
                  value: openTotals.medium,
                  displayValue: String(openTotals.medium),
                  percent: (openTotals.medium / maxOpenSev) * 100,
                  icon: RiBugLine,
                  tint: "var(--color-status-yellow-background)",
                },
                {
                  id: "low",
                  label: "Low & Info",
                  value: openTotals.low + openTotals.info,
                  displayValue: String(openTotals.low + openTotals.info),
                  percent: ((openTotals.low + openTotals.info) / maxOpenSev) * 100,
                  icon: RiCheckDoubleLine,
                  tint: "var(--color-status-blue-background)",
                },
              ],
            },
          ]}
        />
      </section>

      {/* Row 3: Deep Analytics Charts (Luminous Ring + Flow Funnel for single run; gradient spline for multi-run) */}
      {runs.length > 0 && (
        isSingleRun ? (
          <section className="grid w-full grid-cols-1 gap-3 lg:grid-cols-2" aria-label="Scan analytics">
            <BuiRingChartCard
              title={`Severity distribution · ${scopeLabel}`}
              headline={runTotalsBySev.total}
              delta="Latest scan"
              deltaColor="blue"
              centerLabel="Findings"
              controls={
                projectOptions.length > 0 ? (
                  <select
                    aria-label="Filter chart by project"
                    value={scope}
                    onChange={(e) => setScope(e.target.value)}
                    className="h-7 cursor-pointer rounded-lg border border-border-button-default bg-background-primary-default px-2 text-body-2-medium text-text-primary shadow-xs outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                  >
                    <option value="all">All projects</option>
                    {projectOptions.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                ) : undefined
              }
              segments={SEV_ORDER.map((sev, idx) => ({
                key: sev,
                label: SEV_LABELS[idx],
                value: Number(singleRun?.by_severity?.[sev] || 0),
                color: SEV_COLORS[idx],
              })).filter((s) => s.value > 0)}
            />

            <BuiFlowFunnelCard
              title="Risk escalation funnel"
              headline={runTotalsBySev.critHigh}
              delta={runTotalsBySev.critHigh === 0 ? "Low exposure" : "High+ priority"}
              deltaColor={runTotalsBySev.critHigh === 0 ? "lime" : "rose"}
              controls={
                <span className="inline-flex h-7 items-center rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-caption-1-medium text-text-secondary shadow-xs">
                  {singleRun?.label ? `Latest · ${singleRun.label}` : "Latest scan"}
                </span>
              }
              stages={(() => {
                const total = Math.max(1, runTotalsBySev.total);
                const crit = Number(singleRun?.by_severity?.critical || 0);
                const medPlus = runTotalsBySev.critHigh + runTotalsBySev.med;
                return [
                  {
                    key: "all",
                    label: "Total findings",
                    value: runTotalsBySev.total,
                    percent: runTotalsBySev.total > 0 ? 100 : 0,
                    color: "var(--color-chart-2)",
                  },
                  {
                    key: "med_plus",
                    label: "Medium+",
                    value: medPlus,
                    percent: runTotalsBySev.total > 0 ? Math.round((medPlus / total) * 100) : 0,
                    color: "var(--color-chart-6)",
                  },
                  {
                    key: "high_plus",
                    label: "High & Crit",
                    value: runTotalsBySev.critHigh,
                    percent: runTotalsBySev.total > 0 ? Math.round((runTotalsBySev.critHigh / total) * 100) : 0,
                    color: "var(--color-chart-5)",
                  },
                  {
                    key: "crit",
                    label: "Critical",
                    value: crit,
                    percent: runTotalsBySev.total > 0 ? Math.round((crit / total) * 100) : 0,
                    color: "var(--color-chart-3)",
                  },
                ];
              })()}
            />
          </section>
        ) : (
          <section className="grid w-full grid-cols-1 gap-3 lg:grid-cols-2" aria-label="Scan analytics">
            <BuiChartCard
              title={`Findings by run · ${scopeLabel}`}
              headline={runTotalsBySev.total}
              delta={`${runs.length} runs`}
              deltaColor="blue"
              controls={
                projectOptions.length > 0 ? (
                  <select
                    aria-label="Filter chart by project"
                    value={scope}
                    onChange={(e) => setScope(e.target.value)}
                    className="h-7 cursor-pointer rounded-lg border border-border-button-default bg-background-primary-default px-2 text-body-2-medium text-text-primary shadow-xs outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                  >
                    <option value="all">All projects</option>
                    {projectOptions.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                ) : undefined
              }
              tiles={[
                { label: "Critical & High", value: runTotalsBySev.critHigh, color: "#f43f5e" },
                { label: "Medium", value: runTotalsBySev.med, color: "#eab308" },
                { label: "Low & Info", value: runTotalsBySev.lowInfo, color: "#38bdf8" },
              ]}
            >
              <Chart key="multi-area-sev" options={runOptions} series={runSeries} type="area" height={180} />
            </BuiChartCard>

            <BuiChartCard
              title="Severity trend"
              headline={runTotalsBySev.critHigh}
              delta={runTotalsBySev.critHigh === 0 ? "Low exposure" : "High+ priority"}
              deltaColor={runTotalsBySev.critHigh === 0 ? "lime" : "rose"}
              controls={
                <span className="inline-flex h-7 items-center rounded-lg border border-border-button-default bg-background-primary-default px-2 text-caption-1-medium text-text-secondary shadow-xs">
                  {`Last ${runs.length} runs`}
                </span>
              }
              tiles={[
                { label: "Immediate focus", value: runTotalsBySev.critHigh, color: "#f43f5e" },
                { label: "Scheduled fix", value: runTotalsBySev.med, color: "#eab308" },
                { label: "Low / Info", value: runTotalsBySev.lowInfo, color: "#38bdf8" },
              ]}
            >
              <Chart key="multi-area" options={velocityOptions} series={velocitySeries} type="area" height={180} />
            </BuiChartCard>
          </section>
        )
      )}

      {/* Row 4: Bordered Scans Data Table */}
      <BuiTableCard
        kicker="Total results"
        totalLabel={`${filteredScans.length} scan${filteredScans.length === 1 ? "" : "s"}`}
        controls={
          <>
            <select
              aria-label="Filter by project"
              value={tableProject}
              onChange={(e) => setTableProject(e.target.value)}
              className="h-8 cursor-pointer rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-text-primary shadow-xs outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
            >
              <option value="all">All projects</option>
              {projectOptions.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by status"
              value={tableStatus}
              onChange={(e) => setTableStatus(e.target.value)}
              className="h-8 cursor-pointer rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-text-primary shadow-xs outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring"
            >
              <option value="all">All statuses</option>
              <option value="completed">Completed</option>
              <option value="running">Running</option>
              <option value="queued">Queued</option>
              <option value="failed">Failed</option>
              <option value="cancelled">Cancelled</option>
            </select>
            <BuiSearchPill
              value={tableQuery}
              onChange={setTableQuery}
              placeholder="Search scans…"
              ariaLabel="Search recent scans"
              className="w-full sm:w-[200px]"
            />
          </>
        }
        footer={
          filteredScans.length > PAGE_SIZE ? (
            <nav className="flex w-full items-center justify-between gap-2" aria-label="Scans pagination">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setTablePage((p) => Math.max(1, p - 1))}
                className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-medium text-text-primary shadow-xs transition-colors hover:bg-background-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                <RiArrowLeftSLine className="size-4" aria-hidden />
                Previous
              </button>
              <span className="text-body-2-medium text-text-secondary tabular-nums">
                Page {safePage} of {totalPages}
              </span>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setTablePage((p) => Math.min(totalPages, p + 1))}
                className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-medium text-text-primary shadow-xs transition-colors hover:bg-background-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                Next
                <RiArrowRightSLine className="size-4" aria-hidden />
              </button>
            </nav>
          ) : undefined
        }
      >
        <table className="w-full border-collapse text-start">
          <thead>
            <tr className="border-y border-separator-border bg-background-secondary-default">
              <th className="px-3 py-2 text-start text-caption-1-semibold uppercase tracking-[0.04em] text-text-tertiary">Scan / Commit</th>
              <th className="px-3 py-2 text-start text-caption-1-semibold uppercase tracking-[0.04em] text-text-tertiary">Status</th>
              <th className="hidden sm:table-cell px-3 py-2 text-start text-caption-1-semibold uppercase tracking-[0.04em] text-text-tertiary">Project</th>
              <th className="hidden md:table-cell px-3 py-2 text-start text-caption-1-semibold uppercase tracking-[0.04em] text-text-tertiary">Revision</th>
              <th className="px-3 py-2 text-start text-caption-1-semibold uppercase tracking-[0.04em] text-text-tertiary">Findings</th>
              <th className="hidden lg:table-cell px-3 py-2 text-start text-caption-1-semibold uppercase tracking-[0.04em] text-text-tertiary">Timestamp</th>
              <th className="w-[100px] px-3 py-2 text-end text-caption-1-semibold uppercase tracking-[0.04em] text-text-tertiary">Report</th>
            </tr>
          </thead>
          <tbody>
            {!pagedScans.length ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-body-regular text-text-tertiary">
                  No scans match the active filters.{" "}
                  <Link to={needsProject ? "/user/projects/new" : "/user/projects"} className="font-medium text-accent-600">
                    {needsProject ? "Create a project" : "Open projects"}
                  </Link>
                </td>
              </tr>
            ) : (
              pagedScans.map((scan) => {
                const headline = scanHeadline(scan);
                const sha = shortCommit(scan.commit_short, scan.commit_sha);
                const findings = scan.summary?.findings_count;
                const href = `/user/projects/${scan.project_id}/scans/${scan.id}`;
                return (
                  <tr
                    key={scan.id}
                    onClick={() => navigate(href)}
                    className="cursor-pointer border-b border-separator-border last:border-b-0 hover:bg-background-primary-hover/65"
                  >
                    <td className="px-3 py-2">
                      <Link to={href} onClick={(e) => e.stopPropagation()} className="flex min-w-0 items-center gap-2.5 no-underline">
                        <span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-background-tertiary-default text-foreground-icon-primary">
                          <RiTerminalBoxLine className="size-3.5" aria-hidden />
                        </span>
                        <span className="min-w-0">
                          <span className="block max-w-[190px] sm:max-w-[300px] lg:max-w-[420px] xl:max-w-[540px] truncate text-body-medium text-text-primary hover:underline">
                            {headline}
                          </span>
                          <span className="block truncate text-caption-1-regular text-text-tertiary">
                            {scan.target}
                          </span>
                        </span>
                      </Link>
                    </td>
                    <td className="px-3 py-2">
                      <StatusDot tone={statusTone(scan.status)} label={formatStatus(scan.status)} />
                    </td>
                    <td className="hidden sm:table-cell px-3 py-2" onClick={(e) => e.stopPropagation()}>
                      <Link to={`/user/projects/${scan.project_id}`} className="no-underline">
                        <Chip color="blue">{scan.project_name || "Project"}</Chip>
                      </Link>
                    </td>
                    <td className="hidden md:table-cell px-3 py-2">
                      {sha ? (
                        <span className="inline-flex items-center gap-1 rounded-md bg-background-secondary-default px-1.5 py-0.5 font-mono text-caption-1-medium text-text-primary">
                          <RiGitCommitLine className="size-3 text-text-tertiary" aria-hidden />
                          {sha}
                        </span>
                      ) : (
                        <span className="text-body-medium text-text-tertiary">—</span>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      {typeof findings === "number" ? (
                        <Chip variant="subtle" color={findings === 0 ? "lime" : findings >= 10 ? "rose" : "yellow"}>
                          {findings} finding{findings === 1 ? "" : "s"}
                        </Chip>
                      ) : (
                        <Chip variant="subtle" color="neutral">
                          —
                        </Chip>
                      )}
                    </td>
                    <td className="hidden lg:table-cell px-3 py-2 text-body-2-regular whitespace-nowrap text-text-secondary">
                      {formatLocalDateTime(scan.created_at)}
                    </td>
                    <td className="px-3 py-2 text-end" onClick={(e) => e.stopPropagation()}>
                      <Link
                        to={href}
                        aria-label={`Open report for ${headline}`}
                        className="inline-flex h-7 items-center gap-1 rounded-md border border-border-button-default bg-background-primary-default px-2 text-body-2-medium text-text-primary no-underline shadow-xs transition-colors hover:bg-background-primary-hover"
                      >
                        <span className="hidden sm:inline">View</span>
                        <RiArrowRightUpLine className="size-3.5" aria-hidden />
                      </Link>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </BuiTableCard>
    </main>
  );
}
