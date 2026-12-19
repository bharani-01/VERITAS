import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useOutletContext } from "react-router-dom";
import {
  RiAddLine,
  RiArrowLeftSLine,
  RiArrowRightSLine,
  RiArrowRightUpLine,
  RiBugLine,
  RiFolderShield2Line,
  RiGitCommitLine,
  RiGithubFill,
  RiRadarLine,
  RiTerminalBoxLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Button,
  ButtonLink,
  ChartFrame,
  CopyButton,
  DataTableCard,
  DonutDistributionChart,
  HalfGaugeChart,
  KpiGrid,
  LayerDistributionBars,
  PageHeader,
  PageLoader,
  Panel,
  PipelineFunnelChart,
  SearchField,
  SegmentedSwitch,
  SelectField,
  StackedSeverityBarChart,
  StatusDot,
  Tabs,
  TrendAreaChart,
  type DonutSegment,
  type KpiItem,
} from "@/design-system";
import { api } from "@/lib/api";
import { formatStatus } from "@/lib/avatars";
import { detectionCategoryLabel } from "@/lib/detectionLabels";
import { scanHeadline, shortCommit } from "@/lib/scanDisplay";
import { useThemeMode } from "@/lib/theme";
import { formatLocalDateTime } from "@/lib/time";
import type { WorkspaceDashboard } from "@/lib/workspace";

type ShellContext = { onOpenMobileNav?: () => void };

const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const;
const SEV_LABELS = ["Critical", "High", "Medium", "Low", "Info"];
const PAGE_SIZE = 6;

function statusTone(status: string): "green" | "yellow" | "blue" | "rose" | "neutral" {
  const s = status.toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "blue";
}

export function UserDashboardPage() {
  useOutletContext<ShellContext>();
  const navigate = useNavigate();
  const themeMode = useThemeMode();
  const isDark = themeMode === "dark";

  const [data, setData] = useState<WorkspaceDashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [findingsVizMode, setFindingsVizMode] = useState<"flow" | "severity" | "layers" | "projects">("flow");
  const [bentoTab, setBentoTab] = useState<"projects" | "severity">("projects");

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

  const runs = useMemo(() => (allRuns.length > 16 ? allRuns.slice(-16) : allRuns), [allRuns]);

  const runCategories = useMemo(
    () =>
      runs.map((r) => {
        const when = r.created_at ? formatLocalDateTime(r.created_at).split(",")[0] : "";
        const base = r.label || when || "run";
        if (r.project_name) {
          const shortProj = r.project_name.length > 10 ? `${r.project_name.slice(0, 9)}…` : r.project_name;
          return `${base} · ${shortProj}`;
        }
        return base;
      }),
    [runs],
  );

  const sevColors = isDark
    ? ["#fb7185", "#fb923c", "#facc15", "#60a5fa", "#94a3b8"]
    : ["#be123c", "#c2410c", "#b45309", "#1d4ed8", "#475569"];

  const runSeries = useMemo(
    () =>
      SEV_ORDER.map((sev, i) => ({
        name: SEV_LABELS[i],
        color: sevColors[i],
        data: runs.map((r) => Number(r.by_severity?.[sev] || 0)),
      })),
    [runs, sevColors],
  );

  const openSev = charts?.open_by_severity || {};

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

  const layerSegments = useMemo<DonutSegment[]>(() => {
    const palette = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)"];
    const raw = charts?.open_by_engine || {};
    const grouped = new Map<string, number>();
    for (const [eng, val] of Object.entries(raw)) {
      const count = Number(val || 0);
      if (count <= 0) continue;
      const label = detectionCategoryLabel(eng, null);
      grouped.set(label, (grouped.get(label) || 0) + count);
    }
    const sorted = Array.from(grouped.entries()).sort((a, b) => b[1] - a[1]);
    const rolled =
      sorted.length <= 5
        ? sorted
        : [
            ...sorted.slice(0, 4),
            ["Other layers", sorted.slice(4).reduce((s, [, c]) => s + c, 0)] as [string, number],
          ];
    return rolled.map(([label, value], idx) => ({
      key: label,
      label,
      value,
      color: palette[idx % palette.length],
    }));
  }, [charts?.open_by_engine]);

  const projectBreakdownRows = useMemo(() => {
    const map = charts?.open_by_severity_by_project || {};
    return projectOptions
      .map((p) => {
        const b = map[p.id] || {};
        const critical = Number(b.critical || 0);
        const high = Number(b.high || 0);
        const medium = Number(b.medium || 0);
        const lowInfo = Number(b.low || 0) + Number(b.info || 0);
        return { id: p.id, name: p.name, critical, high, medium, lowInfo, total: critical + high + medium + lowInfo };
      })
      .sort((a, b) => b.total - a.total)
      .slice(0, 6);
  }, [charts?.open_by_severity_by_project, projectOptions]);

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
      <main className="w-full px-4 py-5 sm:px-6 lg:px-7">
        <AlertBanner tone="error" title="Could not load workspace">{error}</AlertBanner>
      </main>
    );
  }

  if (!data) {
    return <PageLoader label="Loading security telemetry…" />;
  }

  const openFindings = data.totals.open_findings ?? 0;
  const needsGithub = data.github.configured && !data.github.connected;
  const needsProject = data.totals.projects === 0;
  const recentScans = data.recent_scans;
  const projects = data.projects;

  const completedScans = recentScans.filter((s) => s.status === "completed").length;
  const cleanScans = recentScans.filter((s) => s.status === "completed" && (s.summary?.findings_count ?? 0) === 0).length;
  const activeScans = recentScans.filter((s) => s.status === "running" || s.status === "queued").length;

  const statItems: KpiItem[] = [
    {
      label: "Active Projects",
      value: data.totals.projects,
      delta: data.github.connected ? "GitHub synced" : "Local",
      deltaTone: data.github.connected ? "low" : "neutral",
      icon: RiFolderShield2Line,
      to: "/user/projects",
    },
    {
      label: "Scans This Week",
      value: data.totals.scans_this_week,
      delta: activeScans > 0 ? `${activeScans} live` : `${completedScans} done`,
      deltaTone: activeScans > 0 ? "medium" : "success",
      icon: RiRadarLine,
      to: "/user/projects",
    },
    {
      label: "Open Findings",
      value: openFindings,
      delta: openFindings === 0 ? "All clear" : `${openTotals.critical + openTotals.high} high+`,
      deltaTone: openFindings === 0 ? "success" : "critical",
      icon: RiBugLine,
      to: recentScans[0]
        ? `/user/projects/${recentScans[0].project_id}/scans/${recentScans[0].id}`
        : "/user/projects",
    },
    {
      label: "GitHub Connection",
      value: data.github.connected ? `@${data.github.github_login}` : data.github.configured ? "Disconnected" : "Unconfigured",
      delta: data.github.connected ? "Active" : "Connect",
      deltaTone: data.github.connected ? "success" : "medium",
      icon: RiGithubFill,
      to: "/user/projects/new",
    },
  ];

  const scanCountByProject = new Map<string, number>();
  for (const s of recentScans) {
    scanCountByProject.set(s.project_id, (scanCountByProject.get(s.project_id) || 0) + 1);
  }

  const dominantPct =
    openTotals.total > 0
      ? `${Math.round((Math.max(openTotals.critical, openTotals.high, openTotals.medium, openTotals.low + openTotals.info) / openTotals.total) * 100)}%`
      : "0%";

  const highPlusOpen = openTotals.critical + openTotals.high;
  const medPlusOpen = highPlusOpen + openTotals.medium;
  const totalOpenDenom = Math.max(1, openTotals.total);

  return (
    <main className="v-enter flex w-full flex-col gap-5 px-4 py-5 sm:px-6 lg:px-7">
      <PageHeader
        title="Security Overview"
        subtitle="Cross-repository vulnerability posture, active engine telemetry, and recent scan runs."
        actions={
          <>
            <ButtonLink variant="secondary" to="/user/projects" leadingIcon={RiFolderShield2Line}>
              Projects
            </ButtonLink>
            <ButtonLink variant="primary" to="/user/projects/new" leadingIcon={RiAddLine}>
              New Project
            </ButtonLink>
          </>
        }
      />

      <KpiGrid items={statItems} />

      {(needsGithub || needsProject) ? (
        <AlertBanner
          tone="info"
          title={needsGithub ? "Connect GitHub to unlock automated scans" : "Create your first project"}
          action={
            <ButtonLink variant="primary" size="sm" to="/user/projects/new">
              {needsGithub ? "Connect GitHub" : "New Project"}
            </ButtonLink>
          }
        >
          {needsGithub
            ? "Link your GitHub account to import repositories, switch branches, and receive push webhook scans."
            : "Pick a repository to launch secrets, SCA, SAST, and DAST scanning."}
        </AlertBanner>
      ) : null}

      {/* Bento Row: Pipeline + Open Exposure Gauge + Projects/Severity Breakdown */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3" aria-label="Security breakdown">
        <ChartFrame
          calibrated
          title="Scan Pipeline Coverage"
          headline={recentScans.length}
          delta={`${completedScans} completed`}
          deltaTone={completedScans > 0 ? "success" : "neutral"}
        >
          <LayerDistributionBars
            items={[
              { id: "runs", label: "Total runs", value: recentScans.length, color: "var(--chart-1)" },
              { id: "done", label: "Completed", value: completedScans, color: "var(--status-ok-bar)" },
              { id: "clean", label: "Clean pass", value: cleanScans, color: "var(--chart-2)" },
              { id: "open", label: "Open issues", value: openFindings, color: "var(--sev-crit-bar)" },
            ]}
          />
        </ChartFrame>

        <ChartFrame
          title="Open Exposure"
          headline={openTotals.total}
          delta={openTotals.critical > 0 ? `${openTotals.critical} critical` : "No critical"}
          deltaTone={openTotals.critical > 0 ? "critical" : "success"}
        >
          <HalfGaugeChart
            centerValue={dominantPct}
            centerLabel={openTotals.total > 0 ? "Peak share" : "Clean"}
            slices={[
              { label: "Critical", value: openTotals.critical, color: "var(--sev-crit-bar)" },
              { label: "High", value: openTotals.high, color: "var(--sev-high-bar)" },
              { label: "Medium", value: openTotals.medium, color: "var(--sev-med-bar)" },
              { label: "Low", value: openTotals.low + openTotals.info, color: "var(--sev-low-bar)" },
            ]}
          />
        </ChartFrame>

        <Panel className="flex flex-col justify-between gap-3 md:col-span-2 xl:col-span-1">
          <div className="flex items-center justify-between gap-2">
            <Tabs
              size="sm"
              value={bentoTab}
              onChange={setBentoTab}
              items={[
                { id: "projects", label: "Projects", count: projects.length },
                { id: "severity", label: "Severity", count: openTotals.total },
              ]}
            />
            <Link
              to="/user/projects"
              className="inline-flex items-center gap-1 text-[12px] font-semibold text-[var(--text-accent)] no-underline hover:underline"
            >
              All <RiArrowRightSLine className="size-3.5" aria-hidden="true" />
            </Link>
          </div>

          {bentoTab === "projects" ? (
            projects.length === 0 ? (
              <p className="m-0 py-8 text-center text-[12.5px] text-[var(--text-muted)]">No projects yet.</p>
            ) : (
              <LayerDistributionBars
                items={projects.slice(0, 5).map((p, idx) => {
                  const cnt = scanCountByProject.get(p.id) || 0;
                  return {
                    id: p.id,
                    label: p.name,
                    value: cnt,
                    displayValue: `${cnt} run${cnt === 1 ? "" : "s"}`,
                    color: idx % 2 === 0 ? "var(--chart-1)" : "var(--chart-3)",
                  };
                })}
              />
            )
          ) : (
            <LayerDistributionBars
              items={[
                { id: "c", label: "Critical", value: openTotals.critical, color: "var(--sev-crit-bar)" },
                { id: "h", label: "High", value: openTotals.high, color: "var(--sev-high-bar)" },
                { id: "m", label: "Medium", value: openTotals.medium, color: "var(--sev-med-bar)" },
                { id: "l", label: "Low & Info", value: openTotals.low + openTotals.info, color: "var(--sev-low-bar)" },
              ]}
            />
          )}
        </Panel>
      </section>

      {/* Analytics Charts Row */}
      {(runs.length > 0 || openTotals.total > 0) ? (
        <section className="grid grid-cols-1 gap-4 lg:grid-cols-2" aria-label="Scan analytics">
          <ChartFrame
            calibrated
            title="Findings by Run · All Projects"
            headline={runTotalsBySev.total}
            delta={`${runs.length} run${runs.length === 1 ? "" : "s"}`}
            deltaTone="low"
            tiles={[
              { label: "Critical & High", value: runTotalsBySev.critHigh, color: "var(--sev-crit-bar)" },
              { label: "Medium", value: runTotalsBySev.med, color: "var(--sev-med-bar)" },
              { label: "Low & Info", value: runTotalsBySev.lowInfo, color: "var(--sev-low-bar)" },
            ]}
          >
            <TrendAreaChart categories={runCategories} series={runSeries} height={205} />
          </ChartFrame>

          <ChartFrame
            title="All Project Findings"
            headline={openTotals.total}
            delta={highPlusOpen > 0 ? `${highPlusOpen} high+` : "Low exposure"}
            deltaTone={highPlusOpen > 0 ? "critical" : "success"}
            controls={
              <SegmentedSwitch
                ariaLabel="Findings breakdown visualization"
                value={findingsVizMode}
                onChange={setFindingsVizMode}
                items={[
                  { id: "flow", label: "Funnel" },
                  { id: "severity", label: "Severity" },
                  { id: "layers", label: "Layers" },
                  { id: "projects", label: "Projects" },
                ]}
              />
            }
          >
            {findingsVizMode === "flow" ? (
              <PipelineFunnelChart
                stages={[
                  { key: "all", label: "Open total", value: openTotals.total, percent: openTotals.total > 0 ? 100 : 0, color: "var(--chart-1)" },
                  { key: "med", label: "Medium+", value: medPlusOpen, percent: openTotals.total > 0 ? Math.round((medPlusOpen / totalOpenDenom) * 100) : 0, color: "var(--chart-3)" },
                  { key: "high", label: "High & Crit", value: highPlusOpen, percent: openTotals.total > 0 ? Math.round((highPlusOpen / totalOpenDenom) * 100) : 0, color: "var(--sev-high-bar)" },
                  { key: "crit", label: "Critical", value: openTotals.critical, percent: openTotals.total > 0 ? Math.round((openTotals.critical / totalOpenDenom) * 100) : 0, color: "var(--sev-crit-bar)" },
                ]}
              />
            ) : findingsVizMode === "severity" || findingsVizMode === "layers" ? (
              <DonutDistributionChart
                headline={openTotals.total}
                centerLabel={findingsVizMode === "layers" ? "Layers" : "Findings"}
                segments={
                  findingsVizMode === "layers"
                    ? layerSegments
                    : SEV_ORDER.map((sev, idx) => ({
                        key: sev,
                        label: SEV_LABELS[idx],
                        value: Number(openSev[sev] || 0),
                        color: sevColors[idx],
                      })).filter((s) => s.value > 0)
                }
              />
            ) : (
              <StackedSeverityBarChart
                height={215}
                categories={projectBreakdownRows.map((p) => p.name)}
                series={[
                  { name: "Critical", data: projectBreakdownRows.map((p) => p.critical) },
                  { name: "High", data: projectBreakdownRows.map((p) => p.high) },
                  { name: "Medium", data: projectBreakdownRows.map((p) => p.medium) },
                  { name: "Low & Info", data: projectBreakdownRows.map((p) => p.lowInfo) },
                ]}
              />
            )}
          </ChartFrame>
        </section>
      ) : null}

      {/* Recent Scans Table */}
      <DataTableCard
        kicker="Scan Telemetry"
        title={`${filteredScans.length} scan${filteredScans.length === 1 ? "" : "s"}`}
        controls={
          <>
            <SelectField
              aria-label="Filter by project"
              value={tableProject}
              onChange={(e) => setTableProject(e.target.value)}
              className="w-auto"
            >
              <option value="all">All projects</option>
              {projectOptions.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </SelectField>
            <SelectField
              aria-label="Filter by status"
              value={tableStatus}
              onChange={(e) => setTableStatus(e.target.value)}
              className="w-auto"
            >
              <option value="all">All statuses</option>
              <option value="completed">Completed</option>
              <option value="running">Running</option>
              <option value="queued">Queued</option>
              <option value="failed">Failed</option>
              <option value="cancelled">Cancelled</option>
            </SelectField>
            <SearchField
              value={tableQuery}
              onChange={setTableQuery}
              placeholder="Search scans…"
              className="w-full sm:w-[210px]"
            />
          </>
        }
        footer={
          filteredScans.length > PAGE_SIZE ? (
            <>
              <Button
                variant="secondary"
                size="sm"
                disabled={safePage <= 1}
                leadingIcon={RiArrowLeftSLine}
                onClick={() => setTablePage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <span className="font-mono text-[12px] font-semibold text-[var(--text-muted)] tabular-nums">
                Page {safePage} of {totalPages}
              </span>
              <Button
                variant="secondary"
                size="sm"
                disabled={safePage >= totalPages}
                trailingIcon={RiArrowRightSLine}
                onClick={() => setTablePage((p) => Math.min(totalPages, p + 1))}
              >
                Next
              </Button>
            </>
          ) : undefined
        }
      >
        <table className="v-table">
          <thead>
            <tr>
              <th>Scan / Commit</th>
              <th>Status</th>
              <th className="hidden sm:table-cell">Project</th>
              <th className="hidden md:table-cell">Revision</th>
              <th>Findings</th>
              <th className="hidden lg:table-cell">Timestamp</th>
              <th className="text-right">Report</th>
            </tr>
          </thead>
          <tbody>
            {!pagedScans.length ? (
              <tr>
                <td colSpan={7} className="py-10 text-center text-[13px] text-[var(--text-muted)]">
                  No scans match the active filters.{" "}
                  <Link
                    to={needsProject ? "/user/projects/new" : "/user/projects"}
                    className="font-semibold text-[var(--text-accent)] hover:underline"
                  >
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
                const active = scan.status === "running" || scan.status === "queued";
                const sevCrit = scan.summary?.by_severity?.critical ?? 0;
                const sevHigh = scan.summary?.by_severity?.high ?? 0;
                const findingsInk =
                  findings === 0
                    ? "text-[var(--status-ok-ink)]"
                    : sevCrit > 0 || (findings ?? 0) >= 10
                      ? "text-[var(--sev-crit-ink)]"
                      : sevHigh > 0
                        ? "text-[var(--sev-high-ink)]"
                        : "text-[var(--text-primary)]";

                return (
                  <tr
                    key={scan.id}
                    onClick={() => navigate(href)}
                    className="group cursor-pointer"
                  >
                    <td>
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span className="flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                          <RiTerminalBoxLine className="size-4" aria-hidden="true" />
                        </span>
                        <div className="min-w-0">
                          <div className="max-w-[420px] truncate text-[13px] font-semibold text-[var(--text-primary)] group-hover:underline">
                            {headline}
                          </div>
                          <div className="truncate font-mono text-[11.5px] text-[var(--text-muted)]">
                            {scan.target}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <StatusDot tone={statusTone(scan.status)} pulse={active} label={formatStatus(scan.status)} />
                    </td>
                    <td className="hidden sm:table-cell" onClick={(e) => e.stopPropagation()}>
                      <Link
                        to={`/user/projects/${scan.project_id}`}
                        className="font-semibold text-[var(--text-accent)] no-underline hover:underline"
                      >
                        {scan.project_name || "Project"}
                      </Link>
                    </td>
                    <td className="hidden md:table-cell" onClick={(e) => e.stopPropagation()}>
                      {sha ? (
                        <span className="inline-flex items-center gap-1.5">
                          <span className="inline-flex items-center gap-1 font-mono text-[12px] text-[var(--text-secondary)]">
                            <RiGitCommitLine className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
                            {sha}
                          </span>
                          <CopyButton value={scan.commit_sha || sha} label="SHA" size="xs" />
                        </span>
                      ) : (
                        <span className="text-[var(--text-muted)]">—</span>
                      )}
                    </td>
                    <td>
                      {typeof findings === "number" ? (
                        <span className={`font-mono text-[12.5px] font-semibold tabular-nums ${findingsInk}`}>
                          {findings} finding{findings === 1 ? "" : "s"}
                        </span>
                      ) : (
                        <span className="font-mono text-[12.5px] text-[var(--text-muted)]">—</span>
                      )}
                    </td>
                    <td className="hidden lg:table-cell font-mono text-[12px] text-[var(--text-secondary)] whitespace-nowrap">
                      {formatLocalDateTime(scan.created_at)}
                    </td>
                    <td className="text-right" onClick={(e) => e.stopPropagation()}>
                      <ButtonLink
                        variant="secondary"
                        size="xs"
                        to={href}
                        trailingIcon={RiArrowRightUpLine}
                      >
                        View
                      </ButtonLink>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </DataTableCard>
    </main>
  );
}
