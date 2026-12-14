import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { LoadingMark } from "./LoadingMark";
import { MarkdownReport } from "./MarkdownReport";
import { OrbitLoader } from "./OrbitLoader";
import {
  DeduplicationCalloutBanner,
  Phase6AFindingBadges,
} from "./scan/Phase6AFindingBadges";
import {
  FindingsToolbar,
  type SortOption,
  type GroupByOption,
  type ThreatFilter,
} from "./scan/FindingsToolbar";
import { RiskMatrixCard, computeFindingRiskCell, type RiskCellCoord } from "./scan/RiskMatrixCard";
import { ScanSbomTab } from "./scan/ScanSbomTab";
import type { ScanFindingPhase6A } from "../types/phase6a";
import { api } from "../lib/api";
import {
  detectionCategoryLabel,
  sanitizeFindingText,
  sanitizeProgressLog,
  sanitizeRuleId,
} from "../lib/detectionLabels";
import { githubBlobUrl, githubCommitUrl } from "../lib/githubLinks";
import { exportScanReport, sortFindingsByRisk, type ExportFormat } from "../lib/reportExport";
import { formatScanDuration, scanTriggerLabel, shortCommit } from "../lib/scanDisplay";
import { scanProgressLabel } from "../lib/scanProgress";
import type { Finding, Scan, ScanComplianceResponse } from "../lib/workspace";


type Props = {
  scan: Scan;
  findings: Finding[];
  findingsLoading?: boolean;
  projectName?: string;
  githubRepoFullName?: string | null;
  onClose: () => void;
  onShared?: (scan: Scan) => void;
  onFindingsChange?: (items: Finding[]) => void;
  variant?: "modal" | "page";
  onCancelScan?: () => void;
  cancelBusy?: boolean;
};

const EXPORT_OPTIONS: { value: ExportFormat; label: string }[] = [
  { value: "md", label: "Markdown (.md)" },
  { value: "json", label: "JSON (.json)" },
  { value: "csv", label: "CSV (.csv)" },
  { value: "html", label: "HTML (.html)" },
  { value: "sarif", label: "SARIF (.sarif)" },
];

function IconExport() {
  return (
    <svg className="report-action-icon" viewBox="0 0 24 24" aria-hidden="true">
      <path
        d="M12 3v10m0 0l3.5-3.5M12 13L8.5 9.5M5 15v3a2 2 0 002 2h10a2 2 0 002-2v-3"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function IconBack() {
  return (
    <svg className="finding-back-icon" viewBox="0 0 24 24" aria-hidden="true">
      <path
        d="M15 6l-6 6 6 6"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function IconShare() {
  return (
    <svg className="report-action-icon" viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="18" cy="5" r="2.5" fill="none" stroke="currentColor" strokeWidth="1.75" />
      <circle cx="6" cy="12" r="2.5" fill="none" stroke="currentColor" strokeWidth="1.75" />
      <circle cx="18" cy="19" r="2.5" fill="none" stroke="currentColor" strokeWidth="1.75" />
      <path d="M8.4 10.8l7.2-4.6M8.4 13.2l7.2 4.6" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" />
    </svg>
  );
}

function shareCaption(scan: Scan, projectName?: string) {
  const name = projectName || scan.project_name || scan.target;
  const version = shortCommit(scan.commit_short, scan.commit_sha);
  return version ? `${name} · ${version}` : name;
}

function CommitLink({
  short,
  sha,
  repo,
}: {
  short: string;
  sha?: string | null;
  repo?: string | null;
}) {
  const display = shortCommit(short, sha) || short.slice(0, 7);
  const href = githubCommitUrl(repo, sha || short);
  if (!href) return <code title={sha || undefined}>{display}</code>;
  return (
    <a className="scan-git-link" href={href} target="_blank" rel="noreferrer" title={`Open ${display} on GitHub`}>
      <code>{display}</code>
    </a>
  );
}

function toPhase6AFinding(f: Finding, scanProjectId: string): ScanFindingPhase6A {
  const extra = f as unknown as Partial<ScanFindingPhase6A> & {
    category?: string;
    description?: string;
    line_number?: number;
    owasp?: string;
    code_snippet?: string;
    countermeasure?: string;
    is_suppressed?: boolean;
  };
  return {
    id: f.id,
    scan_id: f.scan_id,
    project_id: scanProjectId,
    engine: f.engine,
    category: extra.category || f.vuln_family || "sast",
    severity: (f.severity as any) || "medium",
    title: f.title,
    description: extra.description || f.message || "",
    file_path: f.file_path || "",
    line_number: extra.line_number ?? f.line_start ?? 0,
    cwe: f.cwe,
    owasp: extra.owasp || f.owasp_category,
    code_snippet: extra.code_snippet || f.snippet,
    countermeasure: extra.countermeasure || "",
    fingerprint: f.fingerprint || String(f.id),
    status: (f.status as any) || "open",
    is_suppressed: Boolean(extra.is_suppressed),
    cve_id: f.cve_id,
    matched_engines: f.matched_engines || [f.engine],
    engine_count: f.engine_count ?? (f.matched_engines ? f.matched_engines.length : 1),
    confidence_level: f.confidence_level ?? "medium",
    epss_score: f.epss_score,
    epss_percentile: f.epss_percentile,
    is_kev: Boolean(f.is_kev),
    kev_due_date: f.kev_due_date,
    effective_priority_score: f.effective_priority_score ?? f.risk_score ?? 0,
    sla_due_at: f.sla_due_at,
    sla_breached: f.sla_breached,
  };
}

export function ScanReportModal({
  scan,
  findings,
  findingsLoading = false,
  projectName,
  githubRepoFullName,
  onClose,
  onShared,
  onFindingsChange: _onFindingsChange,
  variant = "modal",
  onCancelScan,
  cancelBusy = false,
}: Props) {
  const [shareUrl, setShareUrl] = useState<string | null>(
    scan.share_token ? `${window.location.origin}/report/${scan.share_token}` : null,
  );
  const [shareOpen, setShareOpen] = useState(false);
  const [shareBusy, setShareBusy] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportPos, setExportPos] = useState<{ top: number; left: number } | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [activeTab, setActiveTab] = useState<"findings" | "sbom" | "compliance">("findings");
  const [searchQuery, setSearchQuery] = useState("");
  const [sortBy, setSortBy] = useState<SortOption>("risk_desc");
  const [groupBy, setGroupBy] = useState<GroupByOption>("none");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [threatFilter, setThreatFilter] = useState<ThreatFilter>("all");
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [compliance, setCompliance] = useState<ScanComplianceResponse | null>(null);
  const [complianceLoading, setComplianceLoading] = useState(false);
  const [complianceError, setComplianceError] = useState<string | null>(null);
  const [matrixCell, setMatrixCell] = useState<RiskCellCoord | null>(null);
  const [fixPlan, setFixPlan] = useState<{
    branch_name: string;
    commit_message: string;
    pr_title: string;
    pr_body: string;
    unified_diff: string;
  } | null>(null);
  const [fixPlanBusy, setFixPlanBusy] = useState(false);

  useEffect(() => {
    if (activeTab !== "compliance" || (scan.status !== "completed" && scan.status !== "succeeded" && scan.status !== "failed") || !scan.project_id || !scan.id) return;
    let cancelled = false;
    setComplianceLoading(true);
    setComplianceError(null);
    api<ScanComplianceResponse>(`/workspace/projects/${scan.project_id}/scans/${scan.id}/compliance`)
      .then((res) => {
        if (!cancelled) setCompliance(res);
      })
      .catch((err: Error) => {
        if (!cancelled) setComplianceError(err.message);
      })
      .finally(() => {
        if (!cancelled) setComplianceLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeTab, scan.status, scan.project_id, scan.id]);

  const exportWrapRef = useRef<HTMLDivElement>(null);
  const exportBtnRef = useRef<HTMLButtonElement>(null);
  const exportMenuRef = useRef<HTMLDivElement>(null);
  const liveLogRef = useRef<HTMLDivElement>(null);

  const sorted = useMemo(() => sortFindingsByRisk(findings), [findings]);

  const computedMaxRisk = useMemo(() => {
    const fromSummary = scan.risk_summary?.max_risk ?? scan.summary?.max_risk;
    if (typeof fromSummary === "number" && !isNaN(fromSummary)) {
      return fromSummary.toFixed(1);
    }
    if (findings.length > 0) {
      const maxVal = Math.max(
        ...findings.map((f) =>
          Math.max(
            typeof f.effective_priority_score === "number" ? f.effective_priority_score : 0,
            typeof f.risk_score === "number" ? f.risk_score : 0,
          ),
        ),
      );
      return maxVal > 0 ? maxVal.toFixed(1) : "0.0";
    }
    return "—";
  }, [scan.risk_summary, scan.summary, findings]);

  const filteredAndSortedFindings = useMemo(() => {
    let list = [...findings];

    if (matrixCell) {
      list = list.filter((f) => {
        const cell = computeFindingRiskCell(f);
        return cell.likelihood === matrixCell.likelihood && cell.impact === matrixCell.impact;
      });
    }

    if (threatFilter === "kev") {
      list = list.filter((f) => f.is_kev);
    } else if (threatFilter === "high_epss") {
      list = list.filter((f) => (f.epss_score ?? 0) >= 0.1);
    } else if (threatFilter === "multi_engine") {
      list = list.filter((f) => (f.engine_count ?? 1) >= 2);
    } else if (threatFilter === "license") {
      list = list.filter(
        (f) =>
          f.vuln_family === "license" ||
          f.engine === "trivy_license" ||
          (f as any).category === "license",
      );
    }

    if (severityFilter !== "all") {
      list = list.filter((f) => (f.severity || "").toLowerCase() === severityFilter.toLowerCase());
    }

    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase().trim();
      list = list.filter(
        (f) =>
          sanitizeFindingText(f.title).toLowerCase().includes(q) ||
          (f.file_path && f.file_path.toLowerCase().includes(q)) ||
          (f.cve_id && f.cve_id.toLowerCase().includes(q)) ||
          (sanitizeRuleId(f.rule_id) || "").toLowerCase().includes(q) ||
          detectionCategoryLabel(f.engine, f.vuln_family).toLowerCase().includes(q),
      );
    }

    const sevWeight: Record<string, number> = {
      critical: 5,
      high: 4,
      medium: 3,
      low: 2,
      info: 1,
    };
    const getSev = (s?: string | null) => sevWeight[(s || "").toLowerCase()] || 0;

    list.sort((a, b) => {
      switch (sortBy) {
        case "risk_desc":
          return (b.risk_score || 0) - (a.risk_score || 0);
        case "risk_asc":
          return (a.risk_score || 0) - (b.risk_score || 0);
        case "priority_desc": {
          const scoreB = b.effective_priority_score ?? b.risk_score ?? 0;
          const scoreA = a.effective_priority_score ?? a.risk_score ?? 0;
          return scoreB - scoreA;
        }
        case "severity_desc":
          return getSev(b.severity) - getSev(a.severity);
        case "severity_asc":
          return getSev(a.severity) - getSev(b.severity);
        case "epss_desc":
          return (b.epss_score || 0) - (a.epss_score || 0);
        case "title_asc":
          return a.title.localeCompare(b.title);
        case "title_desc":
          return b.title.localeCompare(a.title);
        case "engine_asc":
          return detectionCategoryLabel(a.engine, a.vuln_family).localeCompare(
            detectionCategoryLabel(b.engine, b.vuln_family),
          );
        case "sla_asc":
          return (a.sla_due_at || "9999").localeCompare(b.sla_due_at || "9999");
        default:
          return (b.risk_score || 0) - (a.risk_score || 0);
      }
    });

    return list;
  }, [findings, matrixCell, threatFilter, severityFilter, searchQuery, sortBy]);

  type FindingGroup = {
    key: string;
    label: string;
    items: Finding[];
    maxRisk: number;
  };

  const groupedFindings = useMemo<FindingGroup[]>(() => {
    if (groupBy === "none") return [];

    const sevWeight: Record<string, number> = {
      critical: 5,
      high: 4,
      medium: 3,
      low: 2,
      info: 1,
    };
    const getSev = (s?: string | null) => sevWeight[(s || "").toLowerCase()] || 0;

    const map = new Map<string, { label: string; items: Finding[]; order: number }>();

    for (const f of filteredAndSortedFindings) {
      let key = "other";
      let label = "Other";
      let order = 99;

      if (groupBy === "severity") {
        key = (f.severity || "info").toLowerCase();
        const names: Record<string, string> = {
          critical: "Critical Severity",
          high: "High Severity",
          medium: "Medium Severity",
          low: "Low Severity",
          info: "Informational",
        };
        label = names[key] || `${f.severity.toUpperCase()} Severity`;
        order = 10 - getSev(f.severity);
      } else if (groupBy === "vuln_family") {
        key = (f.vuln_family || "general").toLowerCase();
        label = `Category: ${(f.vuln_family || "General").toUpperCase()}`;
        order = key.charCodeAt(0);
      } else if (groupBy === "engine") {
        const layerLabel = detectionCategoryLabel(f.engine, f.vuln_family);
        key = layerLabel.toLowerCase();
        label = `Analysis Layer: ${layerLabel}`;
        order = key.charCodeAt(0);
      } else if (groupBy === "status") {
        key = f.status.toLowerCase();
        const statusNames: Record<string, string> = {
          open: "Open Findings",
          triage: "Under Triage",
          fixed: "Resolved / Fixed",
          false_positive: "Suppressed / False Positive",
        };
        label = statusNames[key] || f.status;
        const statusOrder: Record<string, number> = { open: 1, triage: 2, fixed: 3, false_positive: 4 };
        order = statusOrder[key] || 5;
      } else if (groupBy === "exploitability") {
        if (f.is_kev) {
          key = "kev";
          label = "Actively Exploited (CISA KEV)";
          order = 1;
        } else if ((f.epss_score ?? 0) >= 0.1) {
          key = "high_epss";
          label = "High EPSS Exploitability (>10%)";
          order = 2;
        } else {
          key = "standard";
          label = "Standard Vulnerabilities";
          order = 3;
        }
      }

      if (!map.has(key)) {
        map.set(key, { label, items: [], order });
      }
      map.get(key)!.items.push(f);
    }

    return Array.from(map.entries())
      .sort((a, b) => a[1].order - b[1].order)
      .map(([key, data]) => {
        const maxRisk = Math.max(
          ...data.items.map((i) =>
            Math.max(
              typeof i.effective_priority_score === "number" ? i.effective_priority_score : 0,
              typeof i.risk_score === "number" ? i.risk_score : 0,
            ),
          ),
          0,
        );
        return {
          key,
          label: data.label,
          items: data.items,
          maxRisk,
        };
      });
  }, [filteredAndSortedFindings, groupBy]);

  const hasActiveFilters = Boolean(
    matrixCell ||
      threatFilter !== "all" ||
      severityFilter !== "all" ||
      searchQuery.trim() ||
      sortBy !== "risk_desc" ||
      groupBy !== "none",
  );

  const resetAllFilters = () => {
    setMatrixCell(null);
    setThreatFilter("all");
    setSeverityFilter("all");
    setSearchQuery("");
    setSortBy("risk_desc");
    setGroupBy("none");
  };

  const toggleGroup = (key: string) => {
    setCollapsedGroups((prev) => ({
      ...prev,
      [key]: !prev[key],
    }));
  };

  const renderFindingRow = (f: Finding) => (
    <li key={f.id}>
      <button
        type="button"
        className="finding-row-btn"
        onClick={() => {
          setSelected(f);
          setFixPlan(null);
        }}
      >
        <span className={`badge ${f.severity}`}>{f.severity}</span>
        <span className="finding-row-main">
          <b>{sanitizeFindingText(f.title)}</b>
          <span className="muted small">
            {detectionCategoryLabel(f.engine, f.vuln_family)}
            {f.file_path
              ? ` · ${f.file_path}${f.line_start ? `:${f.line_start}` : ""}`
              : ""}
            {f.ai_verdict ? ` · AI ${f.ai_verdict}` : ""}
          </span>
          <Phase6AFindingBadges
            finding={toPhase6AFinding(f, scan.project_id)}
          />
        </span>
        <span className="finding-row-status">
          {f.status.replace(/_/g, " ")}
        </span>
        <span
          className="finding-row-risk"
          title={`Risk Score: ${f.risk_score.toFixed(1)} | Effective Priority Score: ${(f.effective_priority_score ?? f.risk_score).toFixed(1)}`}
        >
          {(f.effective_priority_score ?? f.risk_score).toFixed(1)}
        </span>
        <span className="finding-row-chevron" aria-hidden="true">
          <svg viewBox="0 0 24 24">
            <path
              d="M9 6l6 6-6 6"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.75"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        </span>
      </button>
    </li>
  );

  const caption = shareCaption(scan, projectName);
  const scanning = scan.status === "queued" || scan.status === "running";
  const progressPct = Math.max(0, Math.min(100, Number(scan.progress?.percent ?? (scanning ? 2 : 100))));
  const progressLabel = scanProgressLabel(scan.progress, scan.status);
  const liveLogs = scan.progress?.logs || [];
  const findingsSoFar = scan.progress?.findings_so_far ?? 0;

  const aiReport = scan.summary?.ai_report?.trim()
    ? sanitizeFindingText(scan.summary.ai_report.trim())
    : null;

  useEffect(() => {
    const el = liveLogRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [liveLogs.length, scanning]);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key !== "Escape") return;
      if (selected) {
        setSelected(null);
        return;
      }
      if (shareOpen) {
        setShareOpen(false);
        return;
      }
      if (exportOpen) {
        setExportOpen(false);
        return;
      }
      if (variant === "page") return;
      onClose();
    }
    function onDoc(e: MouseEvent) {
      const t = e.target as Node;
      if (exportWrapRef.current?.contains(t) || exportMenuRef.current?.contains(t)) return;
      setExportOpen(false);
    }
    function placeMenu() {
      const btn = exportBtnRef.current;
      if (!btn || !exportOpen) return;
      const r = btn.getBoundingClientRect();
      const width = 208;
      const left = Math.min(Math.max(8, r.right - width), window.innerWidth - width - 8);
      setExportPos({ top: r.bottom + 6, left });
    }
    window.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDoc);
    window.addEventListener("resize", placeMenu);
    window.addEventListener("scroll", placeMenu, true);
    placeMenu();
    return () => {
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDoc);
      window.removeEventListener("resize", placeMenu);
      window.removeEventListener("scroll", placeMenu, true);
    };
  }, [shareOpen, exportOpen, onClose, selected, variant]);

  function toggleExport() {
    setExportOpen((open) => {
      if (open) return false;
      const btn = exportBtnRef.current;
      if (btn) {
        const r = btn.getBoundingClientRect();
        const width = 208;
        const left = Math.min(Math.max(8, r.right - width), window.innerWidth - width - 8);
        setExportPos({ top: r.bottom + 6, left });
      }
      return true;
    });
  }

  function runExport(format: ExportFormat) {
    setExportOpen(false);
    exportScanReport(format, scan, sorted, projectName);
  }

  async function openShare() {
    setShareOpen(true);
    setShareError(null);
    setCopied(false);
    if (shareUrl) return;
    setShareBusy(true);
    try {
      const res = await api<{ share_url: string; scan: Scan }>(`/workspace/scans/${scan.id}/share`, {
        method: "POST",
      });
      setShareUrl(res.share_url);
      onShared?.(res.scan);
    } catch (err) {
      setShareError((err as Error).message);
    } finally {
      setShareBusy(false);
    }
  }

  async function copyShare() {
    if (!shareUrl) return;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
    } catch {
      setShareError("Could not copy link.");
    }
  }

  const blobHref = selected
    ? githubBlobUrl(githubRepoFullName, scan.commit_sha || scan.commit_short, selected.file_path, selected.line_start)
    : null;

  const commitDisplay = shortCommit(scan.commit_short, scan.commit_sha);

  const reportBody = (
    <>
      <div className="report-chrome modal-body-pad">
        <div className="report-topbar">
          <button type="button" className="report-back-btn" onClick={onClose}>
            <IconBack />
            <span>{variant === "page" ? "Back to scans" : "Close"}</span>
          </button>
          <div className="report-top-actions">
            <div className="report-export-menu" ref={exportWrapRef}>
              <button
                type="button"
                ref={exportBtnRef}
                className="btn ghost report-action-btn"
                aria-haspopup="menu"
                aria-expanded={exportOpen}
                disabled={findingsLoading}
                onClick={toggleExport}
              >
                <IconExport />
                Export
                <span className="report-action-caret" aria-hidden>
                  ▾
                </span>
              </button>
            </div>
            <button type="button" className="btn ghost report-action-btn" onClick={() => void openShare()}>
              <IconShare />
              Share
            </button>
          </div>
        </div>

        <header className="report-title-block">
          <p className="modal-kicker">Report</p>
          <h2 id="scan-report-title">{projectName || scan.project_name || "Scan report"}</h2>
        </header>

        <div className="report-meta">
          <div>
            <span className="muted">Target</span>
            <div>
              <b>{scan.target}</b>
            </div>
            {scan.source ? <div className="muted small">{scanTriggerLabel(scan)}</div> : null}
          </div>
          <div>
            <span className="muted">Git version</span>
            <div>
              {commitDisplay ? (
                <>
                  <CommitLink short={commitDisplay} sha={scan.commit_sha} repo={githubRepoFullName} />
                  {scan.commit_message ? <span className="muted"> — {scan.commit_message}</span> : null}
                </>
              ) : (
                <span className="muted">Not available</span>
              )}
            </div>
            {scan.commit_author ? <div className="muted small">{scan.commit_author}</div> : null}
          </div>
          <div>
            <span className="muted">Risk</span>
            {scanning ? (
              <div className="report-meta-scanning-risk" title="Assessing risk and counting findings…">
                <OrbitLoader size="sm" />
                <span className="report-meta-scanning-label">
                  {findingsSoFar > 0 ? `${findingsSoFar} finding${findingsSoFar === 1 ? "" : "s"} so far` : "Assessing…"}
                </span>
              </div>
            ) : (
              <>
                <div>
                  <b>{computedMaxRisk}</b>
                  <span className="muted">
                    {" "}
                    ·{" "}
                    {findingsLoading
                      ? `${scan.summary?.findings_count ?? (findings.length > 0 ? findings.length : "…")} findings`
                      : `${sorted.length} findings`}
                  </span>
                </div>
                {scan.summary?.policy_failed ? (
                  <div className="muted small">Policy failed (≥ {scan.summary.fail_severity})</div>
                ) : null}
              </>
            )}
          </div>
        </div>
      </div>

      {scanning ? (
        <section className="scan-live modal-body-pad" aria-live="polite" aria-busy="true">
          <div className="scan-live-head">
            <div>
              <p className="modal-kicker">Scanning</p>
              <h3 className="scan-live-title">{progressLabel || "Working…"}</h3>
              <p className="muted small">
                {formatScanDuration(scan)}
                {findingsSoFar > 0 ? ` · ${findingsSoFar} finding${findingsSoFar === 1 ? "" : "s"} so far` : ""}
              </p>
            </div>
            {onCancelScan ? (
              <button
                type="button"
                className="btn ghost report-tool-btn"
                disabled={cancelBusy || !!scan.cancel_requested}
                onClick={onCancelScan}
              >
                {scan.cancel_requested || cancelBusy ? "Cancelling…" : "Cancel scan"}
              </button>
            ) : null}
          </div>
          <div className="scan-live-bar" role="progressbar" aria-valuenow={progressPct} aria-valuemin={0} aria-valuemax={100}>
            <div className="scan-live-bar-fill" style={{ width: `${progressPct}%` }} />
          </div>
          <div className="scan-live-pct muted small">{progressPct}%</div>
          <div className="scan-live-log" ref={liveLogRef}>
            {!liveLogs.length ? (
              <p className="muted small">Waiting for scanner output…</p>
            ) : (
              <ul>
                {liveLogs.map((row, i) => (
                  <li key={`${row.t || "log"}-${i}`}>
                    <span className="scan-live-log-msg">{sanitizeProgressLog(row.msg)}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      ) : null}

      {aiReport && !scanning ? (
        <div className="report-ai modal-body-pad">
          <h3 className="report-section-title">AI final report</h3>
          <MarkdownReport source={aiReport} className="ai-report-body" />
        </div>
      ) : null}

      <div className="report-findings modal-body-pad">
        {/* Tab switcher: Findings vs SBOM vs Compliance */}
        <div
          role="tablist"
          aria-label="Scan report views"
          className="inline-flex flex-wrap items-center gap-1 rounded-2lg bg-background-secondary-default p-1 mb-4"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "findings"}
            className={`px-3.5 py-1.5 rounded-lg text-body-medium transition-all cursor-pointer border-0 ${
              activeTab === "findings"
                ? "bg-background-primary-default text-text-primary shadow-card"
                : "bg-transparent text-text-secondary hover:text-text-primary"
            }`}
            onClick={() => setActiveTab("findings")}
          >
            Findings ({findings.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "sbom"}
            className={`px-3.5 py-1.5 rounded-lg text-body-medium transition-all cursor-pointer border-0 ${
              activeTab === "sbom"
                ? "bg-background-primary-default text-text-primary shadow-card"
                : "bg-transparent text-text-secondary hover:text-text-primary"
            }`}
            onClick={() => setActiveTab("sbom")}
          >
            SBOM &amp; Licenses
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "compliance"}
            className={`px-3.5 py-1.5 rounded-lg text-body-medium transition-all cursor-pointer border-0 ${
              activeTab === "compliance"
                ? "bg-background-primary-default text-text-primary shadow-card"
                : "bg-transparent text-text-secondary hover:text-text-primary"
            }`}
            onClick={() => setActiveTab("compliance")}
          >
            Compliance &amp; SLA
          </button>
        </div>

        {activeTab === "compliance" ? (
          <section className="scan-report-section">
            {complianceLoading ? (
              <div className="report-findings-loading">
                <LoadingMark label="Evaluating OWASP Top 10, SOC 2 Type II & ISO 27001 controls…" />
              </div>
            ) : complianceError || !compliance ? (
              <p className="muted small">{complianceError || "Compliance posture unavailable."}</p>
            ) : (
              <div className="flex flex-col gap-4">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-background-secondary-default p-4">
                  <div>
                    <h4 className="m-0 text-title-3-medium text-text-primary">
                      Overall Readiness: {compliance.overall_readiness_score}% · {compliance.overall_verdict}
                    </h4>
                    <span className="text-caption-1-regular text-text-secondary">
                      Overdue SLA: {compliance.total_overdue_sla} · Pending Suppressions: {compliance.pending_suppressions_count} · SBOM Verified:{" "}
                      {compliance.sbom_verified ? "Yes" : "No"}
                    </span>
                  </div>
                  <a
                    className="btn primary btn-sm"
                    href={`/workspace/projects/${scan.project_id}/scans/${scan.id}/compliance/export`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Download Audit Certificate (.html / Print PDF)
                  </a>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  {(
                    [
                      compliance.frameworks.owasp_top_10,
                      compliance.frameworks.soc2,
                      compliance.frameworks.iso27001,
                    ] as const
                  ).map((fw) => (
                    <div
                      key={fw.name}
                      className="rounded-2xl bg-background-secondary-default p-4 flex flex-col justify-between gap-2 border-t-2 border-accent-500"
                    >
                      <div className="text-body-medium text-text-secondary">{fw.name}</div>
                      <div className="text-title-1-medium text-text-primary tabular-nums">{fw.readiness_score}%</div>
                      <div className="text-caption-1-regular text-text-tertiary">
                        Pass: {fw.pass_count} · Warn: {fw.warn_count} · Fail: {fw.fail_count}
                      </div>
                    </div>
                  ))}
                </div>

                {(
                  [
                    compliance.frameworks.owasp_top_10,
                    compliance.frameworks.soc2,
                    compliance.frameworks.iso27001,
                  ] as const
                ).map((fw) => (
                  <div
                    key={fw.name}
                    className="rounded-2xl border border-border-table bg-background-primary-default overflow-hidden"
                  >
                    <div className="px-4 py-2.5 bg-background-secondary-default text-text-primary border-b border-border-table text-body-semibold">
                      {fw.name} ({fw.verdict})
                    </div>
                    <div className="overflow-x-auto">
                      <table className="bui-table">
                        <thead>
                          <tr>
                            <th>Control</th>
                            <th>Objective</th>
                            <th>Status</th>
                            <th>Open Findings</th>
                          </tr>
                        </thead>
                        <tbody>
                          {fw.controls.map((ctrl) => (
                            <tr key={ctrl.control_id}>
                              <td>
                                <code>{ctrl.control_id}</code>
                              </td>
                              <td>
                                <strong className="text-text-primary">{ctrl.title}</strong>
                                <div className="text-caption-1-regular text-text-tertiary">{ctrl.description}</div>
                              </td>
                              <td>
                                <span
                                  className={`badge ${
                                    ctrl.status === "pass"
                                      ? "info"
                                      : ctrl.status === "warn"
                                        ? "medium"
                                        : "critical"
                                  }`}
                                >
                                  {ctrl.status.toUpperCase()}
                                </span>
                              </td>
                              <td className="tabular-nums">{ctrl.finding_count}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        ) : activeTab === "sbom" ? (
          <ScanSbomTab projectId={scan.project_id} scanId={scan.id} />
        ) : scanning ? null : findingsLoading ? (

          <div className="report-findings-loading">
            <LoadingMark
              size="sm"
              label={
                scan.summary?.findings_count
                  ? `Loading ${scan.summary.findings_count} findings…`
                  : "Loading findings…"
              }
            />
          </div>
        ) : (
          <>
            {/* Phase 6A Correlation Callout Banner */}
            {(scan.raw_findings_count && scan.raw_findings_count > (scan.correlated_findings_count ?? findings.length)) ||
            (scan.kev_findings_count ?? 0) > 0 ? (
              <DeduplicationCalloutBanner
                rawCount={scan.raw_findings_count || findings.length}
                correlatedCount={scan.correlated_findings_count || findings.length}
                kevCount={scan.kev_findings_count || 0}
              />
            ) : null}

            {/* 5x5 Quantitative Risk Assessment Matrix */}
            {!scanning && sorted.length > 0 ? (
              <RiskMatrixCard
                findings={sorted}
                selectedCell={matrixCell}
                onSelectCell={setMatrixCell}
              />
            ) : null}

            {/* Findings Toolbar: Search, Sort By, Group By, Severity & Threat Filtering */}
            <FindingsToolbar
              searchQuery={searchQuery}
              onSearchChange={setSearchQuery}
              sortBy={sortBy}
              onSortChange={setSortBy}
              groupBy={groupBy}
              onGroupChange={setGroupBy}
              severityFilter={severityFilter}
              onSeverityFilterChange={setSeverityFilter}
              threatFilter={threatFilter}
              onThreatFilterChange={setThreatFilter}
              totalCount={findings.length}
              filteredCount={filteredAndSortedFindings.length}
              onResetFilters={resetAllFilters}
              hasActiveFilters={hasActiveFilters}
            />

            {!filteredAndSortedFindings.length ? (
              <div className="empty-state compact">
                {findings.length === 0
                  ? "No findings."
                  : "No findings match the selected filters."}
              </div>
            ) : groupBy !== "none" ? (
              <div className="flex flex-col gap-3">
                {groupedFindings.map((group) => {
                  const isCollapsed = collapsedGroups[group.key];
                  return (
                    <div
                      key={group.key}
                      className="rounded-2xl border border-border-table bg-background-primary-default overflow-hidden"
                    >
                      <button
                        type="button"
                        onClick={() => toggleGroup(group.key)}
                        className={`w-full flex items-center justify-between px-4 py-2.5 bg-background-secondary-default border-0 cursor-pointer text-left ${
                          isCollapsed ? "" : "border-b border-border-table"
                        }`}
                      >
                        <div className="flex items-center gap-2">
                          <span className="text-caption-1-medium text-text-tertiary">
                            {isCollapsed ? "▶" : "▼"}
                          </span>
                          <strong className="text-body-semibold text-text-primary">
                            {group.label}
                          </strong>
                          <span className="rounded-full bg-background-primary-default border border-border-button-default px-2 py-0.5 text-caption-1-semibold text-text-secondary">
                            {group.items.length}
                          </span>
                        </div>
                        <span className="text-caption-1-medium text-text-secondary">
                          Max Risk: <strong className="text-text-primary tabular-nums">{group.maxRisk.toFixed(1)}</strong>
                        </span>
                      </button>

                      {!isCollapsed ? (
                        <div className="finding-table !m-0 !border-0 !rounded-none">
                          <div className="finding-table-head" aria-hidden="true">
                            <span>Severity</span>
                            <span>Finding</span>
                            <span>Status</span>
                            <span>Risk</span>
                            <span />
                          </div>
                          <ul className="finding-list">
                            {group.items.map(renderFindingRow)}
                          </ul>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="finding-table">
                <div className="finding-table-head" aria-hidden="true">
                  <span>Severity</span>
                  <span>Finding</span>
                  <span>Status</span>
                  <span>Risk</span>
                  <span />
                </div>
                <ul className="finding-list">
                  {filteredAndSortedFindings.map(renderFindingRow)}
                </ul>
              </div>
            )}
          </>
        )}
      </div>
    </>
  );

  const drawers = (
    <>
      {exportOpen && exportPos
        ? createPortal(
            <div
              ref={exportMenuRef}
              className="report-export-dropdown portal"
              role="menu"
              style={{ top: exportPos.top, left: exportPos.left, width: 208 }}
            >
              <p className="report-export-label">Export as</p>
              {EXPORT_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  role="menuitem"
                  className="report-export-item"
                  onClick={() => runExport(opt.value)}
                >
                  {opt.label}
                </button>
              ))}
            </div>,
            document.body,
          )
        : null}

      {selected
        ? createPortal(
            <div className="modal-root finding-drawer-root" role="presentation">
              <button type="button" className="modal-backdrop" aria-label="Close finding" onClick={() => setSelected(null)} />
              <aside className="finding-drawer" role="dialog" aria-modal="true" aria-labelledby="finding-drawer-title">
                <div className="finding-drawer-top">
                  <button type="button" className="finding-back-btn" aria-label="Back to findings" onClick={() => setSelected(null)}>
                    <IconBack />
                    <span>Back</span>
                  </button>
                </div>
                <div className="finding-drawer-head">
                  <p className="modal-kicker">Finding</p>
                  <h2 id="finding-drawer-title">{sanitizeFindingText(selected.title)}</h2>
                </div>
                <div className="finding-drawer-body">
                  <div className="finding-head">
                    <span className={`badge ${selected.severity}`}>{selected.severity}</span>
                    <span className="badge muted">{selected.vuln_family}</span>
                    <span className="badge muted">risk {selected.risk_score.toFixed(1)}</span>
                  </div>
                  <div style={{ marginTop: "10px", marginBottom: "10px" }}>
                    <Phase6AFindingBadges
                      finding={toPhase6AFinding(selected, scan.project_id)}
                    />
                  </div>
                  <p className="muted small">
                    {detectionCategoryLabel(selected.engine, selected.vuln_family)}
                    {sanitizeRuleId(selected.rule_id) ? ` · ${sanitizeRuleId(selected.rule_id)}` : ""}
                    {selected.cwe ? ` · ${selected.cwe}` : ""}
                  </p>
                  {selected.file_path ? (
                    <p>
                      {blobHref ? (
                        <a href={blobHref} target="_blank" rel="noreferrer" className="scan-git-link">
                          {selected.file_path}
                          {selected.line_start ? `:${selected.line_start}` : ""}
                        </a>
                      ) : (
                        <code>
                          {selected.file_path}
                          {selected.line_start ? `:${selected.line_start}` : ""}
                        </code>
                      )}
                    </p>
                  ) : null}
                  {selected.message ? <p>{sanitizeFindingText(selected.message)}</p> : null}
                  {selected.snippet ? <pre className="finding-snippet">{selected.snippet}</pre> : null}

                  <div style={{ display: "flex", gap: 8, marginTop: 12, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn"
                      disabled={fixPlanBusy}
                      onClick={async () => {
                        setFixPlanBusy(true);
                        try {
                          const plan = await api<{
                            branch_name: string;
                            commit_message: string;
                            pr_title: string;
                            pr_body: string;
                            unified_diff: string;
                          }>(`/workspace/findings/${selected.id}/fix-plan`, { method: "POST" });
                          setFixPlan(plan);
                        } finally {
                          setFixPlanBusy(false);
                        }
                      }}
                    >
                      {fixPlanBusy ? "Generating Patch…" : "Generate Fix Patch / PR"}
                    </button>
                  </div>

                  {fixPlan ? (
                    <div className="mt-3 p-3.5 rounded-2xl border border-border-table bg-background-secondary-default">
                      <div className="flex items-center justify-between gap-2 mb-2">
                        <strong className="text-body-medium text-text-primary">Branch: <code>{fixPlan.branch_name}</code></strong>
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={() => navigator.clipboard.writeText(fixPlan.unified_diff)}
                        >
                          Copy Unified Diff
                        </button>
                      </div>
                      <div className="muted small mb-1.5">
                        Commit: <code>{fixPlan.commit_message}</code>
                      </div>
                      <pre className="finding-snippet">{fixPlan.unified_diff}</pre>
                    </div>
                  ) : null}
                  {selected.ai_verdict ? (
                    <p>
                      <b>AI:</b> {selected.ai_verdict}
                      {selected.ai_rationale ? ` — ${sanitizeFindingText(selected.ai_rationale)}` : ""}
                    </p>
                  ) : null}
                </div>
              </aside>
            </div>,
            document.body,
          )
        : null}

      {shareOpen
        ? createPortal(
            <div className="modal-root share-sheet-root" role="presentation">
              <button type="button" className="modal-backdrop" aria-label="Close share" onClick={() => setShareOpen(false)} />
              <div className="modal-panel share-sheet" role="dialog" aria-modal="true" aria-labelledby="share-report-title">
                <div className="share-sheet-head">
                  <div>
                    <h2 id="share-report-title">Share report</h2>
                    <p className="share-sheet-meta">{caption}</p>
                  </div>
                  <button
                    type="button"
                    className="share-sheet-close"
                    aria-label="Close"
                    onClick={() => setShareOpen(false)}
                  >
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      <path
                        d="M18 6 6 18M6 6l12 12"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.75"
                        strokeLinecap="round"
                      />
                    </svg>
                  </button>
                </div>
                <div className="share-sheet-body">
                  {shareBusy ? <LoadingMark size="sm" label="Creating link…" /> : null}
                  {shareError ? (
                    <p className="notice error" role="alert">
                      {shareError}
                    </p>
                  ) : null}
                  {shareUrl ? (
                    <div className="share-link-row">
                      <input className="share-link-input" type="text" readOnly value={shareUrl} aria-label="Share link" onFocus={(e) => e.currentTarget.select()} />
                      <button type="button" className="btn share-copy-btn" onClick={() => void copyShare()}>
                        {copied ? "Copied" : "Copy"}
                      </button>
                    </div>
                  ) : null}
                </div>
              </div>
            </div>,
            document.body,
          )
        : null}
    </>
  );

  if (variant === "page") {
    return (
      <main className="admin-main scan-report-page">
        <div className="report-page-panel">{reportBody}</div>
        {drawers}
      </main>
    );
  }

  return createPortal(
    <div className="modal-root" role="presentation">
      <button type="button" className="modal-backdrop" aria-label="Close dialog" onClick={onClose} />
      <div className="modal-panel report-modal" role="dialog" aria-modal="true" aria-labelledby="scan-report-title">
        {reportBody}
      </div>
      {drawers}
    </div>,
    document.body,
  );
}
