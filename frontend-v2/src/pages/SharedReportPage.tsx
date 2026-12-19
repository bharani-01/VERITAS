import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  RiAlarmWarningLine,
  RiArrowDownSLine,
  RiArrowRightSLine,
  RiBugLine,
  RiDownloadLine,
  RiExternalLinkLine,
  RiPulseLine,
  RiShieldFlashLine,
  RiSparklingLine,
} from "@remixicon/react";
import {
  ActionMenu,
  AiBadge,
  AlertBanner,
  Badge,
  BrandLockup,
  Button,
  ButtonLink,
  CodeViewer,
  DataTableCard,
  KpiGrid,
  MarkdownReport,
  PageLoader,
  Panel,
  SearchField,
  SelectField,
  SeverityBadge,
  SlideDrawer,
  ThemeToggle,
} from "@/design-system";
import {
  detectionCategoryLabel,
  sanitizeFindingText,
  sanitizeRuleId,
} from "@/lib/detectionLabels";
import { githubBlobUrl, githubCommitUrl } from "@/lib/githubLinks";
import { exportScanReport, sortFindingsByRisk, type ExportFormat } from "@/lib/reportExport";
import { shortCommit } from "@/lib/scanDisplay";
import type { Finding, Scan } from "@/lib/workspace";

type SharedPayload = {
  scan: Scan;
  project: { name: string; github_repo_full_name?: string | null; github_html_url?: string | null };
  items: Finding[];
  total: number;
};

const EXPORT_OPTIONS: { id: ExportFormat; label: string }[] = [
  { id: "md", label: "Markdown (.md)" },
  { id: "json", label: "JSON (.json)" },
  { id: "csv", label: "CSV (.csv)" },
  { id: "html", label: "HTML (.html)" },
  { id: "sarif", label: "SARIF (.sarif)" },
];

export function SharedReportPage() {
  const { token } = useParams();
  const [data, setData] = useState<SharedPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");

  useEffect(() => {
    if (!token) return;
    fetch(`/public/reports/${token}`, { credentials: "omit" })
      .then(async (res) => {
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error((body as { detail?: string }).detail || "Report not found.");
        return body as SharedPayload;
      })
      .then(setData)
      .catch((err: Error) => setError(err.message));
  }, [token]);

  const sorted = useMemo(() => sortFindingsByRisk(data?.items || []), [data]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return sorted.filter((f) => {
      if (severityFilter !== "all" && f.severity.toLowerCase() !== severityFilter) return false;
      if (!q) return true;
      return (
        sanitizeFindingText(f.title).toLowerCase().includes(q) ||
        (f.file_path || "").toLowerCase().includes(q) ||
        detectionCategoryLabel(f.engine, f.vuln_family).toLowerCase().includes(q) ||
        (sanitizeRuleId(f.rule_id) || "").toLowerCase().includes(q)
      );
    });
  }, [sorted, search, severityFilter]);

  if (error) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] p-6">
        <Panel className="flex w-full max-w-md flex-col gap-4">
          <Badge tone="critical" className="w-fit">Unavailable</Badge>
          <h1 className="m-0 text-[20px] font-bold">Report unavailable</h1>
          <AlertBanner tone="error">{error}</AlertBanner>
          <ButtonLink variant="primary" to="/">Go to VERITAS</ButtonLink>
        </Panel>
      </main>
    );
  }

  if (!data) {
    return <PageLoader fullPage label="Loading shared report…" />;
  }

  const { scan, project } = data;
  const repo = project.github_repo_full_name;
  const headShort = shortCommit(scan.commit_short, scan.commit_sha);
  const headHref = headShort ? githubCommitUrl(repo, scan.commit_sha || headShort) : null;
  const blobHref = selected
    ? githubBlobUrl(repo, scan.commit_sha || scan.commit_short, selected.file_path, selected.line_start)
    : null;

  const critHighCount = sorted.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const openCount = sorted.filter((f) => f.status === "open").length;
  const peakRisk = sorted.reduce((mx, f) => Math.max(mx, f.risk_score || 0), 0);

  return (
    <main className="min-h-screen bg-[var(--bg-canvas)] px-4 py-5 text-[var(--text-primary)] sm:px-6 lg:px-8">
      <div className="mx-auto flex w-full max-w-[1440px] flex-col gap-5">
        <header className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-3">
          <div className="flex flex-wrap items-center gap-3">
            <Link to="/" className="no-underline">
              <BrandLockup />
            </Link>
            <Badge tone="low">Shared Read-Only Report</Badge>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <ThemeToggle appearance="segmented" />
            <ActionMenu
              ariaLabel="Export report format"
              trigger={
                <Button variant="secondary" size="sm" leadingIcon={RiDownloadLine} trailingIcon={RiArrowDownSLine}>
                  Export
                </Button>
              }
              items={EXPORT_OPTIONS.map((o) => ({ id: o.id, label: o.label }))}
              onAction={(fmt) => exportScanReport(fmt as ExportFormat, scan, sorted, project.name)}
            />
            <ButtonLink variant="primary" size="sm" to="/">
              Open workspace
            </ButtonLink>
          </div>
        </header>

        <div className="flex flex-col gap-1.5">
          <h1 className="m-0 text-[26px] font-bold tracking-[-0.025em]">{project.name}</h1>
          <p className="m-0 flex flex-wrap items-center gap-2 text-[13.5px] text-[var(--text-muted)]">
            <span className="font-semibold text-[var(--text-primary)]">{scan.target}</span>
            {headShort ? (
              <>
                <span>·</span>
                {headHref ? (
                  <a
                    href={headHref}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono font-semibold text-[var(--text-accent)] hover:underline"
                  >
                    {headShort}
                  </a>
                ) : (
                  <code className="font-mono font-semibold text-[var(--text-primary)]">{headShort}</code>
                )}
                {scan.commit_message ? <span className="max-w-[48ch] truncate">— {scan.commit_message}</span> : null}
              </>
            ) : null}
          </p>
        </div>

        <KpiGrid
          items={[
            { label: "Total findings", value: sorted.length, icon: RiBugLine, delta: `${filtered.length} shown`, deltaTone: "low" },
            { label: "Critical & high", value: critHighCount, icon: RiAlarmWarningLine, delta: critHighCount > 0 ? "Action needed" : "Clear", deltaTone: critHighCount > 0 ? "critical" : "success" },
            { label: "Open findings", value: openCount, icon: RiShieldFlashLine, delta: openCount > 0 ? "Unresolved" : "All closed", deltaTone: openCount > 0 ? "high" : "success" },
            { label: "Peak risk score", value: peakRisk.toFixed(1), icon: RiPulseLine, delta: scan.status, deltaTone: "ai" },
          ]}
        />

        {scan.summary?.ai_report ? (
          <Panel calibrated className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <RiSparklingLine className="size-4 text-[var(--text-accent)]" aria-hidden="true" />
                <h2 className="m-0 text-[15px] font-bold">AI Executive Summary</h2>
              </div>
              <AiBadge>VERITAS AI</AiBadge>
            </div>
            <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-4">
              <MarkdownReport content={sanitizeFindingText(scan.summary.ai_report)} />
            </div>
          </Panel>
        ) : null}

        <DataTableCard
          kicker="Findings breakdown"
          title={`${filtered.length} of ${sorted.length} findings (highest risk first)`}
          controls={
            <>
              <SelectField
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="w-auto"
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </SelectField>
              <SearchField value={search} onChange={setSearch} placeholder="Filter findings…" />
            </>
          }
        >
          {!filtered.length ? (
            <div className="px-4 py-10 text-center text-[13px] text-[var(--text-muted)]">
              No findings match this filter.
            </div>
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Status</th>
                  <th>Risk</th>
                  <th className="text-right">Details</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((f) => (
                  <tr key={f.id} className="cursor-pointer" onClick={() => setSelected(f)}>
                    <td><SeverityBadge severity={f.severity} /></td>
                    <td>
                      <div className="font-semibold text-[var(--text-primary)]">{sanitizeFindingText(f.title)}</div>
                      <div className="mt-0.5 font-mono text-[11.5px] text-[var(--text-muted)]">
                        {detectionCategoryLabel(f.engine, f.vuln_family)}
                        {f.file_path ? ` · ${f.file_path}${f.line_start ? `:${f.line_start}` : ""}` : ""}
                      </div>
                    </td>
                    <td><Badge tone="neutral">{f.status.replace(/_/g, " ")}</Badge></td>
                    <td className="font-mono font-bold tabular-nums">{f.risk_score.toFixed(1)}</td>
                    <td className="text-right">
                      <Button
                        variant="secondary"
                        size="xs"
                        trailingIcon={RiArrowRightSLine}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelected(f);
                        }}
                      >
                        Inspect
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </DataTableCard>
      </div>

      <SlideDrawer
        open={Boolean(selected)}
        onOpenChange={(open) => !open && setSelected(null)}
        title={selected ? sanitizeFindingText(selected.title) : ""}
        subtitle={selected ? `${detectionCategoryLabel(selected.engine, selected.vuln_family)} · Risk ${selected.risk_score.toFixed(1)}` : undefined}
        footer={
          <Button variant="secondary" onClick={() => setSelected(null)}>
            Close
          </Button>
        }
      >
        {selected ? (
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selected.severity} />
              <Badge tone="neutral">{selected.status.replace(/_/g, " ")}</Badge>
              <Badge tone="ai" mono>Risk {selected.risk_score.toFixed(1)}</Badge>
            </div>

            <div className="grid grid-cols-1 gap-3 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-3.5 sm:grid-cols-2">
              <div>
                <span className="block text-[11px] font-bold text-[var(--text-muted)] uppercase">Analysis Layer</span>
                <span className="text-[13px] font-semibold">{detectionCategoryLabel(selected.engine, selected.vuln_family)}</span>
              </div>
              <div>
                <span className="block text-[11px] font-bold text-[var(--text-muted)] uppercase">Rule ID</span>
                <span className="font-mono text-[12px] font-semibold break-all">
                  {sanitizeRuleId(selected.rule_id) || "Standard security check"}
                </span>
              </div>
              {selected.file_path ? (
                <div className="sm:col-span-2">
                  <span className="block text-[11px] font-bold text-[var(--text-muted)] uppercase">Location</span>
                  {blobHref ? (
                    <a
                      href={blobHref}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 font-mono text-[12.5px] font-semibold text-[var(--text-accent)] hover:underline break-all"
                    >
                      <span>{selected.file_path}{selected.line_start ? `:${selected.line_start}` : ""}</span>
                      <RiExternalLinkLine className="size-3.5 shrink-0" aria-hidden="true" />
                    </a>
                  ) : (
                    <code className="font-mono text-[12.5px] break-all">
                      {selected.file_path}{selected.line_start ? `:${selected.line_start}` : ""}
                    </code>
                  )}
                </div>
              ) : null}
            </div>

            {selected.message ? (
              <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-3.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
                {sanitizeFindingText(selected.message)}
              </div>
            ) : null}

            {selected.snippet ? (
              <CodeViewer
                code={selected.snippet}
                title={selected.line_start ? `Code Context · Line ${selected.line_start}` : "Code Context"}
              />
            ) : null}

            {selected.ai_verdict ? (
              <AlertBanner tone="info" title={`AI Assessment: ${selected.ai_verdict}`}>
                {selected.ai_rationale ? sanitizeFindingText(selected.ai_rationale) : "Reviewed by VERITAS AI."}
              </AlertBanner>
            ) : null}
          </div>
        ) : null}
      </SlideDrawer>
    </main>
  );
}
