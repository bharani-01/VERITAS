import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useParams } from "react-router-dom";
import {
  RiAlarmWarningLine,
  RiArrowDownSLine,
  RiArrowLeftSLine,
  RiArrowRightSLine,
  RiBugLine,
  RiCloseLine,
  RiCodeSSlashLine,
  RiDownloadLine,
  RiExternalLinkLine,
  RiPulseLine,
  RiShieldFlashLine,
  RiSparklingLine,
} from "@remixicon/react";
import { BrandLockup } from "../components/BrandMark";
import { LoadingMark } from "../components/LoadingMark";
import { MarkdownReport } from "../components/MarkdownReport";
import { BuiButton, BuiButtonLink } from "../components/boardui/Button";
import { Chip, type ChipColor } from "../components/boardui/Chip";
import { BuiSearchPill, BuiStatRow, BuiTableCard } from "../components/boardui/MarketingWidgets";
import { ThemeToggle } from "../components/boardui/ThemeToggle";
import {
  detectionCategoryLabel,
  sanitizeFindingText,
  sanitizeRuleId,
} from "../lib/detectionLabels";
import { githubBlobUrl, githubCommitUrl } from "../lib/githubLinks";
import { exportScanReport, sortFindingsByRisk, type ExportFormat } from "../lib/reportExport";
import { shortCommit } from "../lib/scanDisplay";
import type { Finding, Scan } from "../lib/workspace";

type SharedPayload = {
  scan: Scan;
  project: { name: string; github_repo_full_name?: string | null; github_html_url?: string | null };
  items: Finding[];
  total: number;
};

const EXPORT_OPTIONS: { value: ExportFormat; label: string }[] = [
  { value: "md", label: "Markdown (.md)" },
  { value: "json", label: "JSON (.json)" },
  { value: "csv", label: "CSV (.csv)" },
  { value: "html", label: "HTML (.html)" },
  { value: "sarif", label: "SARIF (.sarif)" },
];

function severityChipColor(sev: string): ChipColor {
  const s = sev.toLowerCase();
  if (s === "critical") return "rose";
  if (s === "high") return "orange";
  if (s === "medium") return "yellow";
  if (s === "low") return "blue";
  return "neutral";
}

/** Public shared scan report — no login required. */
export function SharedReportPage() {
  const { token } = useParams();
  const [data, setData] = useState<SharedPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const exportWrapRef = useRef<HTMLDivElement>(null);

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

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setSelected(null);
        setExportOpen(false);
      }
    }
    function onDoc(e: MouseEvent) {
      if (!exportWrapRef.current?.contains(e.target as Node)) setExportOpen(false);
    }
    window.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDoc);
    return () => {
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDoc);
    };
  }, []);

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

  const repo = data?.project.github_repo_full_name;
  const headShort = shortCommit(data?.scan.commit_short, data?.scan.commit_sha);
  const headHref = headShort
    ? githubCommitUrl(repo, data?.scan.commit_sha || headShort)
    : null;
  const blobHref = selected
    ? githubBlobUrl(repo, data?.scan.commit_sha || data?.scan.commit_short, selected.file_path, selected.line_start)
    : null;

  if (error) {
    return (
      <main className="shared-report-shell min-h-screen bg-background-canvas text-text-primary flex items-center justify-center p-6">
        <div className="w-full max-w-md rounded-3xl border border-border-table bg-background-primary-default p-6 sm:p-8 shadow-card flex flex-col gap-3">
          <div className="w-fit">
            <Chip variant="caption" color="rose">
              Unavailable
            </Chip>
          </div>
          <h1 className="m-0 text-title-1-medium text-text-primary">Report unavailable</h1>
          <p className="m-0 text-body-regular text-text-secondary">{error}</p>
          <div className="pt-2">
            <BuiButtonLink variant="primary" to="/">
              Go to VERITAS
            </BuiButtonLink>
          </div>
        </div>
      </main>
    );
  }

  if (!data) {
    return (
      <main className="shared-report-shell min-h-screen bg-background-canvas text-text-primary flex items-center justify-center p-6">
        <div className="w-full max-w-md rounded-3xl border border-border-table bg-background-primary-default p-8 shadow-card">
          <LoadingMark label="Loading shared report…" />
        </div>
      </main>
    );
  }

  const { scan, project } = data;
  const critHighCount = sorted.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const openCount = sorted.filter((f) => f.status === "open").length;
  const peakRisk = sorted.reduce((mx, f) => Math.max(mx, f.risk_score || 0), 0);

  return (
    <main className="shared-report-page min-h-screen bg-background-canvas text-text-primary px-4 py-5 sm:px-6 lg:px-8">
      <div className="mx-auto flex w-full max-w-[1440px] flex-col gap-4">
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-background-secondary-default px-4 py-3 border border-border-table/60">
          <div className="flex flex-wrap items-center gap-3">
            <Link
              to="/"
              className="inline-flex items-center rounded-xl bg-white px-2.5 py-1.5 shadow-card border border-neutral-200/80 no-underline"
            >
              <BrandLockup />
            </Link>
            <Chip variant="caption" color="blue">
              Shared Read-Only Report
            </Chip>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <ThemeToggle appearance="segmented" />
            <div className="relative" ref={exportWrapRef}>
              <BuiButton
                type="button"
                variant="secondary"
                leadingIcon={RiDownloadLine}
                trailingIcon={RiArrowDownSLine}
                aria-haspopup="menu"
                aria-expanded={exportOpen}
                onClick={() => setExportOpen((o) => !o)}
              >
                Export
              </BuiButton>
              {exportOpen ? (
                <div
                  className="report-export-dropdown right-0 mt-1.5 min-w-[200px] rounded-2xl border border-border-table bg-background-primary-default p-1.5 shadow-dropdown z-50"
                  role="menu"
                >
                  <p className="m-0 px-2.5 py-1 text-caption-1-semibold text-text-tertiary">Export report as</p>
                  {EXPORT_OPTIONS.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      role="menuitem"
                      className="report-export-item w-full rounded-lg px-2.5 py-1.5 text-left text-body-medium text-text-primary hover:bg-background-secondary-default"
                      onClick={() => {
                        setExportOpen(false);
                        exportScanReport(opt.value, scan, sorted, project.name);
                      }}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>
            <BuiButtonLink variant="primary" to="/">
              Open workspace
            </BuiButtonLink>
          </div>
        </div>

        <header className="flex flex-col gap-1 px-0.5">
          <div className="flex items-center gap-3">
            <span
              aria-hidden="true"
              className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 text-body-semibold text-white shadow-xs"
            >
              {project.name.slice(0, 1).toUpperCase()}
            </span>
            <h1 className="m-0 text-[1.625rem] leading-[1.2] font-semibold tracking-[-0.025em] text-text-primary sm:text-[1.875rem]">
              {project.name}
            </h1>
          </div>
          <p className="m-0 flex flex-wrap items-center gap-1.5 text-[0.875rem] leading-[1.45] text-text-secondary">
            <span>{scan.target}</span>
            {headShort ? (
              <>
                <span>· Git</span>
                {headHref ? (
                  <a className="scan-git-link font-mono text-accent-500" href={headHref} target="_blank" rel="noreferrer">
                    <code>{headShort}</code>
                  </a>
                ) : (
                  <code className="font-mono">{headShort}</code>
                )}
                {scan.commit_message ? <span>— {scan.commit_message}</span> : null}
              </>
            ) : null}
          </p>
        </header>

        <BuiStatRow
          items={[
            {
              label: "Total findings",
              value: sorted.length,
              icon: RiBugLine,
              delta: `${filtered.length} shown`,
              deltaColor: "blue",
            },
            {
              label: "Critical & high",
              value: critHighCount,
              icon: RiAlarmWarningLine,
              delta: critHighCount > 0 ? "Action needed" : "Clear",
              deltaColor: critHighCount > 0 ? "rose" : "lime",
            },
            {
              label: "Open findings",
              value: openCount,
              icon: RiShieldFlashLine,
              delta: openCount > 0 ? "Unresolved" : "All closed",
              deltaColor: openCount > 0 ? "orange" : "lime",
            },
            {
              label: "Peak risk score",
              value: peakRisk.toFixed(1),
              icon: RiPulseLine,
              delta: scan.status,
              deltaColor: "purple",
            },
          ]}
        />

        {scan.summary?.ai_report ? (
          <section className="rounded-2xl bg-background-secondary-default p-4 sm:p-5 flex flex-col gap-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="flex size-8 items-center justify-center rounded-xl bg-stat-card-icon-background shadow-card text-accent-500">
                  <RiSparklingLine className="size-4" aria-hidden />
                </span>
                <h2 className="m-0 text-body-semibold text-text-primary">AI Executive Summary</h2>
              </div>
              <Chip variant="caption" color="purple">
                VERITAS AI
              </Chip>
            </div>
            <div className="rounded-2xl bg-background-inner-default p-4 shadow-card border border-border-table/50">
              <MarkdownReport source={sanitizeFindingText(scan.summary.ai_report)} className="ai-report-body" />
            </div>
          </section>
        ) : null}

        <BuiTableCard
          kicker="Findings breakdown"
          totalLabel={`${filtered.length} of ${sorted.length} findings (highest risk first)`}
          controls={
            <>
              <select
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="h-9 rounded-full border border-border-button-default bg-background-primary-default px-3 text-body-medium text-text-primary outline-none focus:border-border-focus-ring"
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <BuiSearchPill value={search} onChange={setSearch} placeholder="Filter findings…" />
            </>
          }
        >
          {!filtered.length ? (
            <div className="px-4 py-10 text-center text-body-regular text-text-tertiary">
              No findings match this filter.
            </div>
          ) : (
            <table className="bui-table">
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
                  <tr
                    key={f.id}
                    className="cursor-pointer hover:bg-background-secondary-default/70 transition-colors"
                    onClick={() => setSelected(f)}
                  >
                    <td>
                      <Chip variant="bold" color={severityChipColor(f.severity)}>
                        {f.severity}
                      </Chip>
                    </td>
                    <td>
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <span className="text-body-medium text-text-primary">{sanitizeFindingText(f.title)}</span>
                        <span className="text-caption-1-regular text-text-tertiary font-mono">
                          {detectionCategoryLabel(f.engine, f.vuln_family)}
                          {f.file_path ? ` · ${f.file_path}${f.line_start ? `:${f.line_start}` : ""}` : ""}
                        </span>
                      </div>
                    </td>
                    <td>
                      <Chip variant="caption" color="neutral">
                        {f.status.replace(/_/g, " ")}
                      </Chip>
                    </td>
                    <td className="tabular-nums text-body-medium text-text-primary">{f.risk_score.toFixed(1)}</td>
                    <td className="text-right">
                      <BuiButton
                        type="button"
                        variant="ghost"
                        size="small"
                        trailingIcon={RiArrowRightSLine}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelected(f);
                        }}
                      >
                        Inspect
                      </BuiButton>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </BuiTableCard>
      </div>

      {selected
        ? createPortal(
            <div className="fixed inset-0 z-50 flex justify-end" role="presentation">
              <button
                type="button"
                aria-label="Close finding"
                onClick={() => setSelected(null)}
                className="fixed inset-0 cursor-pointer border-0 bg-black/45 backdrop-blur-[2px]"
              />
              <aside
                role="dialog"
                aria-modal="true"
                aria-labelledby="shared-finding-title"
                className="relative z-10 flex h-full w-full max-w-[680px] flex-col border-l border-separator-border bg-background-primary-default text-text-primary shadow-2xl"
              >
                <div className="flex items-center justify-between gap-2 border-b border-separator-border bg-background-primary-default px-5 py-3.5">
                  <BuiButton
                    type="button"
                    variant="secondary"
                    size="small"
                    leadingIcon={RiArrowLeftSLine}
                    onClick={() => setSelected(null)}
                  >
                    Back
                  </BuiButton>
                  <div className="flex items-center gap-2">
                    <Chip variant="bold" color={severityChipColor(selected.severity)} className="capitalize">
                      {selected.severity}
                    </Chip>
                    <Chip variant="caption" color="purple" className="tabular-nums">
                      Risk {selected.risk_score.toFixed(1)}
                    </Chip>
                    <button
                      type="button"
                      aria-label="Close"
                      onClick={() => setSelected(null)}
                      className="inline-flex size-7 cursor-pointer items-center justify-center rounded-lg border border-border-button-default bg-background-primary-default text-text-secondary hover:text-text-primary"
                    >
                      <RiCloseLine className="size-4" aria-hidden />
                    </button>
                  </div>
                </div>

                <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-5">
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] font-semibold tracking-wider text-text-tertiary uppercase">
                        Finding detail
                      </span>
                      <span className="text-text-tertiary">·</span>
                      <Chip variant="caption" color="neutral" className="capitalize">
                        {selected.status.replace(/_/g, " ")}
                      </Chip>
                    </div>
                    <h2 id="shared-finding-title" className="m-0 text-title-3-semibold text-text-primary break-words">
                      {sanitizeFindingText(selected.title)}
                    </h2>
                  </div>

                  <div className="grid grid-cols-1 gap-3 rounded-xl border border-separator-border bg-background-secondary-default/55 p-3.5 sm:grid-cols-2">
                    <div className="flex flex-col gap-0.5">
                      <span className="text-caption-1-medium text-text-tertiary">Analysis layer</span>
                      <span className="text-body-2-medium text-text-primary">
                        {detectionCategoryLabel(selected.engine, selected.vuln_family)}
                      </span>
                    </div>
                    <div className="flex flex-col gap-0.5">
                      <span className="text-caption-1-medium text-text-tertiary">Rule identifier</span>
                      <span className="font-mono text-caption-1-medium text-text-primary break-all">
                        {sanitizeRuleId(selected.rule_id) || "Standard security check"}
                      </span>
                    </div>
                    {selected.file_path && (
                      <div className="flex flex-col gap-0.5 sm:col-span-2">
                        <span className="text-caption-1-medium text-text-tertiary">Source location</span>
                        {blobHref ? (
                          <a
                            href={blobHref}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex w-fit items-center gap-1.5 font-mono text-body-2-medium text-accent-500 hover:underline break-all"
                          >
                            <span>
                              {selected.file_path}
                              {selected.line_start ? `:${selected.line_start}` : ""}
                            </span>
                            <RiExternalLinkLine className="size-3.5 shrink-0" aria-hidden />
                          </a>
                        ) : (
                          <code className="font-mono text-body-2-medium text-text-primary break-all">
                            {selected.file_path}
                            {selected.line_start ? `:${selected.line_start}` : ""}
                          </code>
                        )}
                      </div>
                    )}
                  </div>

                  {selected.message ? (
                    <div className="flex flex-col gap-1.5">
                      <span className="text-caption-1-semibold tracking-wider text-text-tertiary uppercase">
                        Summary &amp; context
                      </span>
                      <p className="m-0 rounded-xl border border-separator-border bg-background-secondary-default/35 p-3.5 text-body-2-regular leading-relaxed text-text-primary">
                        {sanitizeFindingText(selected.message)}
                      </p>
                    </div>
                  ) : null}

                  {selected.snippet ? (
                    <div className="overflow-hidden rounded-xl border border-separator-border bg-background-secondary-default/45">
                      <div className="flex items-center justify-between border-b border-separator-border px-3.5 py-2 text-caption-1-medium text-text-secondary">
                        <span className="inline-flex items-center gap-1.5">
                          <RiCodeSSlashLine className="size-3.5" aria-hidden />
                          Code context
                        </span>
                        {selected.line_start ? (
                          <span className="font-mono text-text-tertiary">Line {selected.line_start}</span>
                        ) : null}
                      </div>
                      <pre className="m-0 overflow-x-auto bg-background-primary-default p-3.5 font-mono text-caption-1-regular leading-relaxed text-text-primary whitespace-pre-wrap">
                        {selected.snippet}
                      </pre>
                    </div>
                  ) : null}

                  {selected.ai_verdict ? (
                    <div className="flex items-start gap-2.5 rounded-xl border border-separator-border bg-status-purple-background/40 p-3.5">
                      <RiSparklingLine className="mt-0.5 size-4 shrink-0 text-status-purple-text" aria-hidden />
                      <div className="min-w-0">
                        <span className="block text-body-2-semibold text-text-primary">
                          AI Assessment: {selected.ai_verdict}
                        </span>
                        {selected.ai_rationale && (
                          <p className="m-0 mt-1 text-caption-1-regular leading-relaxed text-text-secondary">
                            {sanitizeFindingText(selected.ai_rationale)}
                          </p>
                        )}
                      </div>
                    </div>
                  ) : null}

                  <p className="m-0 text-caption-1-regular text-text-tertiary">
                    Read-only shared view — sign in to change status or suppress.
                  </p>
                </div>
              </aside>
            </div>,
            document.body,
          )
        : null}
    </main>
  );
}
