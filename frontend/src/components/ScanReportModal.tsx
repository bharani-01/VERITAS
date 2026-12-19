import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  RiAlarmWarningLine,
  RiArrowDownSLine,
  RiArrowLeftSLine,
  RiArrowRightSLine,
  RiBugLine,
  RiCheckLine,
  RiCloseLine,
  RiCodeSSlashLine,
  RiDownloadLine,
  RiExternalLinkLine,
  RiFileCopyLine,
  RiGitBranchLine,
  RiGitCommitLine,
  RiGitPullRequestLine,
  RiPulseLine,
  RiRadarLine,
  RiRefreshLine,
  RiShareLine,
  RiShieldCheckLine,
  RiSparklingLine,
} from "@remixicon/react";
import { cx } from "@/utils/cx";
import { GitHubBotInstallPrompt } from "./GitHubBotInstallPrompt";
import { BuiButton } from "./boardui/Button";
import { Chip, Counter, StatusDot, type ChipColor } from "./boardui/Chip";
import {
  BuiFlowFunnelCard,
  BuiPageHeader,
  BuiRingChartCard,
  BuiStatRow,
  type BuiStatItem,
  type FlowFunnelStage,
  type RingSegment,
} from "./boardui/MarketingWidgets";
import { LoadingMark } from "./LoadingMark";
import { MarkdownReport } from "./MarkdownReport";
import { OrbitLoader } from "./OrbitLoader";
import { DeduplicationCalloutBanner, Phase6AFindingBadges } from "./scan/Phase6AFindingBadges";
import {
  FindingsToolbar,
  type GroupByOption,
  type SortOption,
  type ThreatFilter,
} from "./scan/FindingsToolbar";
import { RiskMatrixCard, computeFindingRiskCell, type RiskCellCoord } from "./scan/RiskMatrixCard";
import { ScanSbomTab } from "./scan/ScanSbomTab";
import type { ScanFindingPhase6A } from "../types/phase6a";
import {
  consumeAiSummaryStream,
  initialAiStreamState,
  reduceAiStreamState,
  type AiLiveStreamState,
} from "../lib/aiStream";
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
import type {
  Finding,
  FindingFixPlan,
  FindingFixPrResult,
  Scan,
  ScanComplianceResponse,
} from "../lib/workspace";

type Props = {
  scan: Scan;
  findings: Finding[];
  findingsLoading?: boolean;
  projectName?: string;
  githubRepoFullName?: string | null;
  onClose: () => void;
  onShared?: (scan: Scan) => void;
  onScanUpdated?: (scan: Scan) => void;
  onFindingsChange?: (items: Finding[]) => void;
  variant?: "modal" | "page";
  onCancelScan?: () => void;
  cancelBusy?: boolean;
  wsAiState?: AiLiveStreamState | null;
};

const EXPORT_OPTIONS: { value: ExportFormat; label: string }[] = [
  { value: "md", label: "Markdown (.md)" },
  { value: "json", label: "JSON (.json)" },
  { value: "csv", label: "CSV (.csv)" },
  { value: "html", label: "HTML (.html)" },
  { value: "sarif", label: "SARIF (.sarif)" },
];

const SEVERITY_FUNNEL_META: Array<{ key: string; label: string; hex: string }> = [
  { key: "critical", label: "Critical", hex: "var(--color-rose-500)" },
  { key: "high", label: "High", hex: "var(--color-orange-500)" },
  { key: "medium", label: "Medium", hex: "var(--color-amber-500)" },
  { key: "low", label: "Low", hex: "var(--color-chart-6)" },
  { key: "info", label: "Info", hex: "var(--color-chart-5)" },
];

const LAYER_FUNNEL_COLORS = [
  "var(--color-chart-2)",
  "var(--color-chart-6)",
  "var(--color-chart-5)",
  "var(--color-chart-3)",
  "var(--color-chart-1)",
];

function severityChipColor(sev?: string | null): ChipColor {
  const s = (sev || "").toLowerCase();
  if (s === "critical") return "rose";
  if (s === "high") return "orange";
  if (s === "medium") return "yellow";
  if (s === "low") return "blue";
  return "neutral";
}

function scanStatusTone(status: string): "green" | "yellow" | "indigo" | "rose" | "neutral" {
  const s = status.toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "indigo";
}

function shareCaption(scan: Scan, projectName?: string) {
  const name = projectName || scan.project_name || scan.target;
  const version = shortCommit(scan.commit_short, scan.commit_sha);
  return version ? `${name} · ${version}` : name;
}

function formatAuthorName(author?: string | null): string | null {
  if (!author) return null;
  const cleaned = author.replace(/\s*<[^>]*>/g, "").trim();
  return cleaned || author.trim() || null;
}

function extractAiPreview(md: string): string {
  const lines = md
    .split(/\r?\n/)
    .map((line) =>
      line
        .replace(/^#{1,6}\s+/, "")
        .replace(/^[-*]\s+/, "")
        .replace(/\*\*(.*?)\*\*/g, "$1")
        .replace(/__(.*?)__/g, "$1")
        .replace(/`([^`]*)`/g, "$1")
        .trim(),
    )
    .filter((line) => line && !line.startsWith("```") && !line.startsWith("|"));
  return lines.slice(0, 3).join(" ").slice(0, 240);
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
  onScanUpdated,
  onFindingsChange,
  variant = "modal",
  onCancelScan,
  cancelBusy = false,
  wsAiState = null,
}: Props) {
  const [shareUrl, setShareUrl] = useState<string | null>(
    scan.share_token ? `${window.location.origin}/report/${scan.share_token}` : null,
  );
  const [shareOpen, setShareOpen] = useState(false);
  const [shareBusy, setShareBusy] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [diffCopied, setDiffCopied] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportPos, setExportPos] = useState<{ top: number; left: number } | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [activeTab, setActiveTab] = useState<"findings" | "ai" | "sbom" | "compliance">("findings");
  const [searchQuery, setSearchQuery] = useState("");
  const [sortBy, setSortBy] = useState<SortOption>("risk_desc");
  const [groupBy, setGroupBy] = useState<GroupByOption>("none");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [distributionMode, setDistributionMode] = useState<"flow" | "severity" | "layers">("flow");
  const [threatFilter, setThreatFilter] = useState<ThreatFilter>("all");
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [compliance, setCompliance] = useState<ScanComplianceResponse | null>(null);
  const [complianceLoading, setComplianceLoading] = useState(false);
  const [complianceError, setComplianceError] = useState<string | null>(null);
  const [matrixCell, setMatrixCell] = useState<RiskCellCoord | null>(null);
  const [fixPlan, setFixPlan] = useState<FindingFixPlan | null>(null);
  const [fixPlanBusy, setFixPlanBusy] = useState(false);
  const [fixPlanError, setFixPlanError] = useState<string | null>(null);
  const [promptCopied, setPromptCopied] = useState(false);
  const [todoChecked, setTodoChecked] = useState<Record<number, boolean>>({});
  const [prResult, setPrResult] = useState<FindingFixPrResult | null>(null);
  const [prBusy, setPrBusy] = useState(false);
  const [prError, setPrError] = useState<string | null>(null);
  const [aiReportOverride, setAiReportOverride] = useState<string | null | undefined>(undefined);
  const [aiBusy, setAiBusy] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [sseAiState, setSseAiState] = useState<AiLiveStreamState | null>(null);

  const exportWrapRef = useRef<HTMLDivElement>(null);
  const exportBtnRef = useRef<HTMLButtonElement>(null);
  const exportMenuRef = useRef<HTMLDivElement>(null);
  const liveLogRef = useRef<HTMLDivElement>(null);
  const aiAbortRef = useRef<AbortController | null>(null);

  const scanning = scan.status === "queued" || scan.status === "running";
  const canGenerateAi = !scanning && scan.status !== "cancelled";
  const progressPct = Math.max(0, Math.min(100, Number(scan.progress?.percent ?? (scanning ? 2 : 100))));
  const progressLabel = scanProgressLabel(scan.progress, scan.status);
  const liveLogs = scan.progress?.logs || [];
  const findingsSoFar = scan.progress?.findings_so_far ?? 0;

  useEffect(() => {
    aiAbortRef.current?.abort();
    aiAbortRef.current = null;
    setAiReportOverride(undefined);
    setAiError(null);
    setSseAiState(null);
    return () => {
      aiAbortRef.current?.abort();
      aiAbortRef.current = null;
    };
  }, [scan.id]);

  const activeAiStream = useMemo<AiLiveStreamState | null>(() => {
    const hasWs = Boolean(wsAiState && (wsAiState.streamId || wsAiState.lastSeq >= 0 || wsAiState.streaming || wsAiState.draftMarkdown));
    if (sseAiState && hasWs && wsAiState) {
      if (sseAiState.streamId && wsAiState.streamId && sseAiState.streamId === wsAiState.streamId) {
        return sseAiState.lastSeq >= wsAiState.lastSeq ? sseAiState : wsAiState;
      }
      return sseAiState.streaming ? sseAiState : wsAiState;
    }
    return sseAiState ?? (hasWs ? wsAiState : null);
  }, [sseAiState, wsAiState]);

  const isAiStreaming = Boolean(aiBusy || activeAiStream?.streaming);
  const liveDraftReport = activeAiStream?.draftMarkdown?.trim()
    ? sanitizeFindingText(activeAiStream.draftMarkdown.trim())
    : null;
  const rawAiReport = aiReportOverride !== undefined ? aiReportOverride : scan.summary?.ai_report;
  const persistedAiReport = rawAiReport?.trim() ? sanitizeFindingText(rawAiReport.trim()) : null;
  const aiReport = isAiStreaming ? (liveDraftReport || persistedAiReport) : (persistedAiReport || liveDraftReport);
  const showStreamingMarkdown = Boolean(isAiStreaming && liveDraftReport);

  useEffect(() => {
    if (activeTab === "ai" && !aiReport && !isAiStreaming && !canGenerateAi) {
      setActiveTab("findings");
    }
  }, [activeTab, aiReport, isAiStreaming, canGenerateAi]);

  useEffect(() => {
    if (
      activeTab !== "compliance" ||
      (scan.status !== "completed" && scan.status !== "succeeded" && scan.status !== "failed") ||
      !scan.project_id ||
      !scan.id
    ) {
      return;
    }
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

  const sorted = useMemo(() => sortFindingsByRisk(findings), [findings]);

  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) {
      const k = (f.severity || "info").toLowerCase();
      counts[k] = (counts[k] || 0) + 1;
    }
    return counts;
  }, [findings]);

  const categoryCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const f of findings) {
      const label = detectionCategoryLabel(f.engine, f.vuln_family);
      map.set(label, (map.get(label) || 0) + 1);
    }
    const sortedEntries = Array.from(map.entries()).sort((a, b) => b[1] - a[1]);
    if (sortedEntries.length <= 5) return sortedEntries;
    const head = sortedEntries.slice(0, 4);
    const tailCount = sortedEntries.slice(4).reduce((sum, [, c]) => sum + c, 0);
    return [...head, ["Other layers", tailCount] as [string, number]];
  }, [findings]);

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
    return "0.0";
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
          return sanitizeFindingText(a.title).localeCompare(sanitizeFindingText(b.title));
        case "title_desc":
          return sanitizeFindingText(b.title).localeCompare(sanitizeFindingText(a.title));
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
      const width = 212;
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
        const width = 212;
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

  async function generateAiSummary() {
    if (aiBusy || !canGenerateAi) return;
    aiAbortRef.current?.abort();
    const controller = new AbortController();
    aiAbortRef.current = controller;

    setAiBusy(true);
    setAiError(null);
    setAiReportOverride(undefined);
    setSseAiState({
      ...initialAiStreamState(),
      streaming: true,
      stage: "connecting",
      detail: "Starting full-scan AI analysis…",
    });
    setActiveTab("ai");

    try {
      const res = await consumeAiSummaryStream(
        `/workspace/projects/${scan.project_id}/scans/${scan.id}/ai-summary?stream=1`,
        {
          signal: controller.signal,
          onEvent: (ev) => {
            setSseAiState((prev) => reduceAiStreamState(prev ?? initialAiStreamState(), ev));
          },
        },
      );
      const nextMd = res.ai_report ?? res.scan?.summary?.ai_report ?? null;
      if (nextMd) {
        setAiReportOverride(nextMd);
      }
      if (res.scan) {
        onScanUpdated?.(res.scan);
      }
      if (onFindingsChange) {
        try {
          const fRes = await api<{ items: Finding[] }>(`/workspace/scans/${scan.id}/findings`);
          onFindingsChange(fRes.items);
        } catch {
          // keep current findings if refresh fails
        }
      }
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      setAiError((err as Error).message || "Could not generate AI Executive Summary.");
    } finally {
      if (aiAbortRef.current === controller) {
        aiAbortRef.current = null;
      }
      setAiBusy(false);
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

  function openFindingDrawer(finding: Finding) {
    setSelected(finding);
    setFixPlan(null);
    setFixPlanError(null);
    setPrResult(null);
    setPrError(null);
    setDiffCopied(false);
    setPromptCopied(false);
    setTodoChecked({});
  }

  function applyUpdatedFinding(updated: Finding) {
    setSelected((prev) => (prev && prev.id === updated.id ? { ...prev, ...updated } : prev));
    if (onFindingsChange) {
      onFindingsChange(findings.map((item) => (item.id === updated.id ? { ...item, ...updated } : item)));
    }
  }

  async function handleGenerateFixPlan(findingId: string) {
    setFixPlanBusy(true);
    setFixPlanError(null);
    setDiffCopied(false);
    setPromptCopied(false);
    setTodoChecked({});
    try {
      const plan = await api<FindingFixPlan>(`/workspace/findings/${findingId}/fix-plan`, {
        method: "POST",
      });
      setFixPlan(plan);
    } catch (err) {
      setFixPlanError((err as Error).message || "Could not generate remediation patch.");
    } finally {
      setFixPlanBusy(false);
    }
  }

  async function handleOpenPullRequest(findingId: string) {
    setPrBusy(true);
    setPrError(null);
    setDiffCopied(false);
    setPromptCopied(false);
    try {
      const payload = fixPlan
        ? {
            unified_diff: fixPlan.unified_diff,
            branch_name: fixPlan.branch_name,
            commit_message: fixPlan.commit_message,
            pr_title: fixPlan.pr_title,
            pr_body: fixPlan.pr_body,
          }
        : {};
      const res = await api<FindingFixPrResult>(`/workspace/findings/${findingId}/fix-pr`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setPrResult(res);
      setFixPlan({
        finding_id: res.finding_id,
        scan_id: res.scan_id,
        project_id: res.project_id,
        branch_name: res.branch_name,
        commit_message: res.commit_message,
        pr_title: res.pr_title,
        pr_body: res.pr_body,
        unified_diff: res.unified_diff,
        can_open_pr: true,
        remediation_kind: res.remediation_kind,
        confidence: res.confidence,
        confidence_score: res.confidence_score,
        confidence_reason: res.confidence_reason,
        diff_verified: res.diff_verified,
        target_file: res.target_file,
        todo_steps: res.todo_steps,
        ai_fix_prompt: res.ai_fix_prompt,
        remediation_pr_url: res.pr_url,
        remediation_pr_number: res.pr_number,
        remediation_pr_state: res.pr_state,
        remediation_branch: res.branch_name,
      });
      if (res.finding) {
        applyUpdatedFinding(res.finding);
      } else {
        applyUpdatedFinding({
          ...(selected as Finding),
          remediation_pr_url: res.pr_url,
          remediation_pr_number: res.pr_number,
          remediation_branch: res.branch_name,
          remediation_pr_state: res.pr_state,
        });
      }
    } catch (err) {
      setPrError((err as Error).message || "Could not create GitHub Pull Request.");
    } finally {
      setPrBusy(false);
    }
  }

  const caption = shareCaption(scan, projectName);
  const resolvedProjectName = projectName || scan.project_name || "Scan report";
  const commitDisplay = shortCommit(scan.commit_short, scan.commit_sha);
  const authorDisplay = formatAuthorName(scan.commit_author);
  const commitHref = commitDisplay ? githubCommitUrl(githubRepoFullName, scan.commit_sha || commitDisplay) : null;
  const blobHref = selected
    ? githubBlobUrl(githubRepoFullName, scan.commit_sha || scan.commit_short, selected.file_path, selected.line_start)
    : null;

  const critHighCount = (severityCounts.critical || 0) + (severityCounts.high || 0);
  const openCount = findings.filter((f) => f.status === "open").length;
  const kevCount = findings.filter((f) => f.is_kev).length;
  const aiPreview = aiReport ? extractAiPreview(aiReport) : "";

  const funnelStages = useMemo<FlowFunnelStage[]>(() => {
    const total = Math.max(1, findings.length);
    const medPlus = findings.length - (severityCounts.low || 0) - (severityCounts.info || 0);
    const stages = [
      {
        key: "all",
        label: "All findings",
        value: findings.length,
        percent: findings.length > 0 ? 100 : 0,
        color: "var(--color-chart-2)",
        active: severityFilter === "all" && !searchQuery.trim(),
      },
      {
        key: "medium",
        label: "Medium+",
        value: medPlus,
        percent: findings.length > 0 ? Math.round((medPlus / total) * 100) : 0,
        color: "var(--color-chart-6)",
        active: severityFilter === "medium",
      },
      {
        key: "high",
        label: "High & Crit",
        value: critHighCount,
        percent: findings.length > 0 ? Math.round((critHighCount / total) * 100) : 0,
        color: "var(--color-chart-5)",
        active: severityFilter === "high",
      },
      {
        key: "critical",
        label: "Critical",
        value: severityCounts.critical || 0,
        percent: findings.length > 0 ? Math.round(((severityCounts.critical || 0) / total) * 100) : 0,
        color: "var(--color-chart-3)",
        active: severityFilter === "critical",
      },
    ];
    return stages;
  }, [findings.length, severityCounts, critHighCount, severityFilter, searchQuery]);

  const ringSegments = useMemo<RingSegment[]>(() => {
    if (distributionMode === "layers") {
      return categoryCounts.map(([label, count], idx) => ({
        key: label,
        label,
        value: count,
        color: LAYER_FUNNEL_COLORS[idx % LAYER_FUNNEL_COLORS.length],
        active: searchQuery.trim().toLowerCase() === label.toLowerCase(),
      }));
    }
    return SEVERITY_FUNNEL_META.map((s) => ({
      key: s.key,
      label: s.label,
      value: severityCounts[s.key] || 0,
      color: s.hex,
      active: severityFilter === s.key,
    })).filter((s) => s.value > 0);
  }, [distributionMode, categoryCounts, severityCounts, severityFilter, searchQuery]);

  const kpiItems: BuiStatItem[] = [
    {
      label: "Total findings",
      value: scanning ? findingsSoFar : findingsLoading ? scan.summary?.findings_count ?? "…" : sorted.length,
      icon: RiBugLine,
      delta: scanning
        ? "In progress"
        : findingsLoading
          ? "Loading"
          : sorted.length === 0
            ? "Clean pass"
            : `${openCount} open`,
      deltaColor: scanning ? "yellow" : sorted.length === 0 ? "lime" : "blue",
      subtitle: scan.target,
    },
    {
      label: "Critical & high",
      value: scanning ? "—" : critHighCount,
      icon: RiAlarmWarningLine,
      delta: scanning
        ? "Evaluating"
        : kevCount > 0
          ? `${kevCount} KEV exploit${kevCount > 1 ? "s" : ""}`
          : critHighCount > 0
            ? "Action needed"
            : "Clear",
      deltaColor: scanning ? "neutral" : kevCount > 0 || critHighCount > 0 ? "rose" : "lime",
      subtitle: scan.summary?.policy_failed ? `Policy failed ≥ ${scan.summary.fail_severity}` : "Priority exposure",
    },
    {
      label: "Peak risk score",
      value: scanning ? "—" : computedMaxRisk,
      icon: RiPulseLine,
      delta: scanning
        ? "Pending"
        : Number(computedMaxRisk) >= 75
          ? "Critical / High"
          : Number(computedMaxRisk) >= 40
            ? "Moderate"
            : Number(computedMaxRisk) > 0
              ? "Low"
              : undefined,
      deltaColor: scanning
        ? "neutral"
        : Number(computedMaxRisk) >= 75
          ? "rose"
          : Number(computedMaxRisk) >= 40
            ? "orange"
            : "lime",
      subtitle: scanTriggerLabel(scan),
    },
    {
      label: scanning ? "Live progress" : "Telemetry & AI",
      value: scanning ? `${progressPct}%` : formatScanDuration(scan),
      icon: RiRadarLine,
      delta: scanning ? "Active" : aiReport ? "AI summary" : "Deterministic",
      deltaColor: scanning ? "yellow" : aiReport ? "blue" : "neutral",
      subtitle: scanning
        ? progressLabel || "Running"
        : scan.raw_findings_count && scan.raw_findings_count > sorted.length
          ? `${scan.raw_findings_count - sorted.length} duplicates merged`
          : commitDisplay
            ? `commit ${commitDisplay}`
            : undefined,
    },
  ];

  const renderFindingTable = (rows: Finding[]) => (
    <div className="w-full overflow-x-auto">
      <table className="bui-table">
        <thead>
          <tr>
            <th className="w-[100px]">Severity</th>
            <th>Finding</th>
            <th className="hidden md:table-cell">Layer</th>
            <th className="hidden sm:table-cell">Status</th>
            <th className="text-right">Risk</th>
            <th className="text-right w-[84px]">Details</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => {
            const layerLabel = detectionCategoryLabel(f.engine, f.vuln_family);
            const effScore = f.risk_score.toFixed(1);
            const pScoreVal = f.effective_priority_score && f.effective_priority_score > 0 ? f.effective_priority_score.toFixed(1) : null;
            return (
              <tr
                key={f.id}
                onClick={() => openFindingDrawer(f)}
                className="cursor-pointer transition-colors hover:bg-background-secondary-default/70"
              >
                <td className="align-top pt-3">
                  <Chip variant="bold" color={severityChipColor(f.severity)} className="capitalize">
                    {f.severity}
                  </Chip>
                </td>
                <td className="min-w-0">
                  <div className="flex min-w-0 flex-col gap-1">
                    <span className="line-clamp-2 text-body-medium text-text-primary">
                      {sanitizeFindingText(f.title)}
                    </span>
                    <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-caption-1-regular text-text-tertiary">
                      <span className="md:hidden">{layerLabel}</span>
                      {f.file_path && (
                        <code className="font-mono text-text-secondary">
                          {f.file_path}
                          {f.line_start ? `:${f.line_start}` : ""}
                        </code>
                      )}
                      {f.ai_verdict && (
                        <span className="text-status-purple-text">· AI {f.ai_verdict}</span>
                      )}
                      {f.remediation_pr_url && (
                        <a
                          href={f.remediation_pr_url}
                          target="_blank"
                          rel="noreferrer"
                          onClick={(e) => e.stopPropagation()}
                          className="inline-flex items-center gap-1 rounded-md border border-status-lime-border bg-status-lime-background px-1.5 py-0.5 font-mono text-[11px] font-medium text-status-lime-text hover:underline"
                          title={`Open Pull Request #${f.remediation_pr_number ?? ""} on GitHub`}
                        >
                          <RiGitPullRequestLine className="size-3" aria-hidden />
                          <span>PR #{f.remediation_pr_number ?? "Open"}</span>
                        </a>
                      )}
                    </div>
                    <Phase6AFindingBadges finding={toPhase6AFinding(f, scan.project_id)} />
                  </div>
                </td>
                <td className="hidden whitespace-nowrap text-caption-1-medium text-text-secondary md:table-cell">
                  {layerLabel}
                </td>
                <td className="hidden sm:table-cell">
                  <Chip variant="caption" color={f.status === "open" ? "neutral" : f.status === "fixed" ? "lime" : "blue"} className="capitalize">
                    {f.status.replace(/_/g, " ")}
                  </Chip>
                </td>
                <td
                  className="text-right tabular-nums text-body-medium text-text-primary"
                  title={pScoreVal ? `Risk Score: ${effScore} | Priority Score: ${pScoreVal}/10` : `Risk Score: ${effScore}`}
                >
                  {effScore}
                </td>
                <td className="text-right">
                  <BuiButton
                    type="button"
                    variant="ghost"
                    size="xs"
                    trailingIcon={RiArrowRightSLine}
                    onClick={(e) => {
                      e.stopPropagation();
                      openFindingDrawer(f);
                    }}
                  >
                    Inspect
                  </BuiButton>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );

  const reportContent = (
    <div className="flex w-full flex-col gap-5">
      <BuiPageHeader
        breadcrumbs={
          variant === "page"
            ? [
                { label: "Projects", to: "/user/projects" },
                { label: resolvedProjectName, to: `/user/projects/${scan.project_id}` },
                { label: commitDisplay || "Scan report" },
              ]
            : undefined
        }
        leading={
          variant === "modal" ? (
            <BuiButton
              type="button"
              variant="secondary"
              size="small"
              leadingIcon={RiArrowLeftSLine}
              onClick={onClose}
            >
              Close
            </BuiButton>
          ) : undefined
        }
        title={
          <>
            <span id="scan-report-title">{resolvedProjectName}</span>
            {scan.status !== "completed" && scan.status !== "succeeded" && (
              <StatusDot tone={scanStatusTone(scan.status)} label={scan.status.toLowerCase()} />
            )}
            {scan.summary?.policy_failed && (
              <Chip variant="bold" color="rose">
                Policy failed ≥ {scan.summary.fail_severity}
              </Chip>
            )}
          </>
        }
        subtitle={
          <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-medium text-text-primary/85">{scan.target}</span>
            <span aria-hidden className="text-text-tertiary">·</span>
            <span>{scanTriggerLabel(scan)}</span>
            {commitDisplay && (
              <>
                <span aria-hidden className="text-text-tertiary">·</span>
                <span className="inline-flex items-center gap-1">
                  <RiGitCommitLine className="size-3.5 text-text-tertiary" aria-hidden />
                  {commitHref ? (
                    <a className="font-mono text-accent-500 hover:underline" href={commitHref} target="_blank" rel="noreferrer">
                      {commitDisplay}
                    </a>
                  ) : (
                    <code className="font-mono text-text-primary/85">{commitDisplay}</code>
                  )}
                </span>
              </>
            )}
            {scan.commit_message && (
              <span className="max-w-[44ch] truncate text-text-secondary" title={scan.commit_message}>
                — {scan.commit_message}
              </span>
            )}
            {authorDisplay && (
              <>
                <span aria-hidden className="text-text-tertiary">·</span>
                <span className="text-text-tertiary">{authorDisplay}</span>
              </>
            )}
          </span>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {variant === "page" && (
              <BuiButton
                type="button"
                variant="secondary"
                leadingIcon={RiArrowLeftSLine}
                onClick={onClose}
              >
                Back to scans
              </BuiButton>
            )}
            {scanning && onCancelScan && (
              <BuiButton
                type="button"
                variant="danger"
                disabled={cancelBusy || !!scan.cancel_requested}
                onClick={onCancelScan}
              >
                {scan.cancel_requested || cancelBusy ? "Cancelling…" : "Cancel scan"}
              </BuiButton>
            )}
            <div ref={exportWrapRef} className="relative">
              <BuiButton
                ref={exportBtnRef}
                type="button"
                variant="secondary"
                leadingIcon={RiDownloadLine}
                trailingIcon={RiArrowDownSLine}
                aria-haspopup="menu"
                aria-expanded={exportOpen}
                disabled={findingsLoading}
                onClick={toggleExport}
              >
                Export
              </BuiButton>
            </div>
            <BuiButton
              type="button"
              variant="primary"
              leadingIcon={RiShareLine}
              onClick={() => void openShare()}
            >
              Share
            </BuiButton>
          </div>
        }
      />

      {/* 4-Card KPI Strip matching BoardUI Dashboard & Shared Report */}
      <BuiStatRow items={kpiItems} />

      {/* Live Scanning Progress & Telemetry Console */}
      {scanning ? (
        <section
          aria-live="polite"
          aria-busy="true"
          className="flex flex-col gap-3 rounded-xl border border-separator-border bg-background-secondary-default p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <OrbitLoader size="sm" />
              <div>
                <h2 className="m-0 text-body-semibold text-text-primary">{progressLabel || "Scanning repository…"}</h2>
                <p className="m-0 text-caption-1-regular text-text-secondary">
                  {formatScanDuration(scan)}
                  {findingsSoFar > 0 ? ` · ${findingsSoFar} finding${findingsSoFar === 1 ? "" : "s"} identified so far` : ""}
                </p>
              </div>
            </div>
            <span className="font-mono text-title-3-semibold text-text-primary tabular-nums">{progressPct}%</span>
          </div>

          <div
            role="progressbar"
            aria-valuenow={progressPct}
            aria-valuemin={0}
            aria-valuemax={100}
            className="h-2 w-full overflow-hidden rounded-full bg-background-tertiary-default"
          >
            <div
              className="h-full rounded-full bg-accent-500 transition-[width] duration-300 ease-out"
              style={{ width: `${progressPct}%` }}
            />
          </div>

          <div
            ref={liveLogRef}
            className="max-h-56 overflow-y-auto rounded-lg border border-separator-border bg-background-primary-default p-3 font-mono text-caption-1-regular text-text-secondary"
          >
            {!liveLogs.length ? (
              <p className="m-0 text-text-tertiary">Waiting for scanner telemetry…</p>
            ) : (
              <ul className="m-0 flex list-none flex-col gap-1 p-0">
                {liveLogs.map((row, i) => (
                  <li key={`${row.t || "log"}-${i}`} className="leading-relaxed">
                    {sanitizeProgressLog(row.msg)}
                  </li>
                ))}
              </ul>
            )}
          </div>
          {isAiStreaming || liveDraftReport ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-separator-border bg-background-primary-default px-3 py-2">
              <div className="flex min-w-0 items-center gap-2 text-caption-1-medium text-text-secondary">
                <RiSparklingLine className="size-4 shrink-0 text-accent-500" aria-hidden />
                <span className="truncate">
                  {activeAiStream?.detail || "Streaming live AI Executive Summary…"}
                </span>
              </div>
              <BuiButton
                type="button"
                variant="secondary"
                size="xs"
                trailingIcon={RiArrowRightSLine}
                onClick={() => setActiveTab("ai")}
              >
                Watch live stream
              </BuiButton>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Main Segmented Workspace Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border">
        <div role="tablist" aria-label="Scan report sections" className="flex flex-wrap items-center gap-5">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "findings"}
            onClick={() => setActiveTab("findings")}
            className={cx(
              "-mb-px inline-flex cursor-pointer items-center gap-2 border-0 border-b-2 bg-transparent py-2.5 text-body-medium outline-none transition-colors",
              activeTab === "findings"
                ? "border-accent-500 text-text-primary"
                : "border-transparent text-text-secondary hover:text-text-primary",
            )}
          >
            <RiBugLine className="size-4 text-text-tertiary" aria-hidden />
            <span>Findings</span>
            <Counter color={activeTab === "findings" ? "primary" : "neutral"}>{findings.length}</Counter>
          </button>

          {aiReport || isAiStreaming || canGenerateAi ? (
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "ai"}
              onClick={() => setActiveTab("ai")}
              className={cx(
                "-mb-px inline-flex cursor-pointer items-center gap-2 border-0 border-b-2 bg-transparent py-2.5 text-body-medium outline-none transition-colors",
                activeTab === "ai"
                  ? "border-accent-500 text-text-primary"
                  : "border-transparent text-text-secondary hover:text-text-primary",
              )}
            >
              <RiSparklingLine className="size-4 text-accent-500" aria-hidden />
              <span>AI Summary</span>
              {isAiStreaming ? <StatusDot tone="yellow" label="live" /> : null}
            </button>
          ) : null}

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "sbom"}
            onClick={() => setActiveTab("sbom")}
            className={cx(
              "-mb-px inline-flex cursor-pointer items-center gap-2 border-0 border-b-2 bg-transparent py-2.5 text-body-medium outline-none transition-colors",
              activeTab === "sbom"
                ? "border-accent-500 text-text-primary"
                : "border-transparent text-text-secondary hover:text-text-primary",
            )}
          >
            <RiGitBranchLine className="size-4 text-text-tertiary" aria-hidden />
            <span>SBOM &amp; Licenses</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "compliance"}
            onClick={() => setActiveTab("compliance")}
            className={cx(
              "-mb-px inline-flex cursor-pointer items-center gap-2 border-0 border-b-2 bg-transparent py-2.5 text-body-medium outline-none transition-colors",
              activeTab === "compliance"
                ? "border-accent-500 text-text-primary"
                : "border-transparent text-text-secondary hover:text-text-primary",
            )}
          >
            <RiShieldCheckLine className="size-4 text-text-tertiary" aria-hidden />
            <span>Compliance &amp; SLA</span>
          </button>
        </div>
      </div>

      {/* Tab Content */}
      {activeTab === "ai" && (aiReport || isAiStreaming) ? (
        <section className="flex flex-col gap-3 rounded-xl border border-separator-border bg-background-secondary-default p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="flex size-8 items-center justify-center rounded-lg border border-separator-border bg-stat-card-icon-background text-accent-500 shadow-xs">
                <RiSparklingLine className="size-4" aria-hidden />
              </span>
              <div>
                <h2 className="m-0 text-body-semibold text-text-primary">AI Executive Security Report</h2>
                <span className="text-caption-1-regular text-text-tertiary">
                  {isAiStreaming
                    ? "Analyzing every finding across active security layers and streaming live"
                    : "Prioritized risk narrative and remediation guidance"}
                </span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {canGenerateAi ? (
                <BuiButton
                  type="button"
                  variant="secondary"
                  size="xs"
                  leadingIcon={RiRefreshLine}
                  disabled={isAiStreaming}
                  onClick={() => void generateAiSummary()}
                >
                  {isAiStreaming ? "Streaming…" : "Regenerate"}
                </BuiButton>
              ) : null}
              <Chip variant="caption" color={isAiStreaming ? "blue" : "purple"}>
                {isAiStreaming ? "Streaming Live" : "VERITAS AI"}
              </Chip>
            </div>
          </div>
          {isAiStreaming ? (
            <div
              aria-live="polite"
              className="flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-separator-border bg-background-primary-default px-3.5 py-2.5"
            >
              <div className="flex min-w-0 items-center gap-2.5">
                <OrbitLoader size="sm" />
                <span className="text-body-2-medium text-text-primary">
                  {activeAiStream?.detail || "Preparing full-scan investigation…"}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {typeof activeAiStream?.inspected === "number" &&
                typeof activeAiStream?.totalFindings === "number" &&
                activeAiStream.totalFindings > 0 ? (
                  <Chip variant="caption" color="blue" className="tabular-nums">
                    {activeAiStream.inspected} / {activeAiStream.totalFindings} inspected
                  </Chip>
                ) : null}
                {typeof activeAiStream?.savedFixes === "number" && activeAiStream.savedFixes > 0 ? (
                  <Chip variant="caption" color="lime" className="tabular-nums">
                    {activeAiStream.savedFixes} fixes saved
                  </Chip>
                ) : null}
              </div>
            </div>
          ) : null}
          {aiError ? (
            <p className="notice error m-0" role="alert">
              {aiError}
            </p>
          ) : null}
          <div className="rounded-xl border border-separator-border bg-background-primary-default p-4 sm:p-5">
            {showStreamingMarkdown && liveDraftReport ? (
              <MarkdownReport source={liveDraftReport} isStreaming={true} className="md-report max-w-none" />
            ) : isAiStreaming && !aiReport ? (
              <div className="flex flex-col items-start gap-2 py-2 text-body-2-regular text-text-secondary">
                <p className="m-0 font-medium text-text-primary">
                  Investigating findings and saving prioritized fix steps…
                </p>
                <p className="m-0 text-caption-1-regular text-text-tertiary">
                  Tokens will appear here word by word as soon as the report narrative begins.
                </p>
              </div>
            ) : aiReport ? (
              <MarkdownReport source={aiReport} isStreaming={isAiStreaming} className="md-report max-w-none" />
            ) : null}
          </div>
        </section>
      ) : activeTab === "ai" && canGenerateAi ? (
        <section className="flex flex-col gap-3.5 rounded-xl border border-separator-border bg-background-secondary-default p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <span className="flex size-9 shrink-0 items-center justify-center rounded-xl border border-separator-border bg-stat-card-icon-background text-accent-500 shadow-xs">
                <RiSparklingLine className="size-4" aria-hidden />
              </span>
              <div className="flex flex-col gap-1">
                <h2 className="m-0 text-body-semibold text-text-primary">AI Executive Security Report</h2>
                <p className="m-0 max-w-2xl text-body-2-regular text-text-secondary">
                  {scan.scan_mode === "rules_only"
                    ? "This scan ran in Rules-only mode before Rules + AI was enabled, so no AI summary was created."
                    : scan.summary?.ai_status === "skipped_no_key"
                      ? "AI summary generation was skipped when this scan ran because no cloud AI provider key was configured at the time."
                      : "Generate an executive security summary and prioritized remediation guidance from these scan findings."}
                </p>
              </div>
            </div>
            <BuiButton
              type="button"
              variant="primary"
              size="small"
              leadingIcon={RiSparklingLine}
              disabled={aiBusy}
              onClick={() => void generateAiSummary()}
            >
              {aiBusy ? "Generating summary…" : "Generate AI Summary"}
            </BuiButton>
          </div>
          {aiError ? (
            <p className="notice error m-0" role="alert">
              {aiError}
            </p>
          ) : null}
        </section>
      ) : activeTab === "compliance" ? (
        <section className="flex flex-col gap-3.5">
          {complianceLoading ? (
            <div className="rounded-xl border border-separator-border bg-background-secondary-default p-10">
              <LoadingMark label="Evaluating OWASP Top 10, SOC 2 Type II & ISO 27001 controls…" />
            </div>
          ) : complianceError || !compliance ? (
            <div className="rounded-xl border border-separator-border bg-background-secondary-default p-6 text-body-2-regular text-text-secondary">
              {complianceError || "Compliance posture unavailable for this scan."}
            </div>
          ) : (
            <div className="flex flex-col gap-3.5">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-separator-border bg-background-secondary-default p-4">
                <div>
                  <h3 className="m-0 text-headline-semibold text-text-primary">
                    Overall Readiness: {compliance.overall_readiness_score}% · {compliance.overall_verdict}
                  </h3>
                  <span className="text-caption-1-regular text-text-secondary">
                    Overdue SLA: {compliance.total_overdue_sla} · Pending Suppressions: {compliance.pending_suppressions_count} · SBOM Verified:{" "}
                    {compliance.sbom_verified ? "Yes" : "No"}
                  </span>
                </div>
                <a
                  href={`/workspace/projects/${scan.project_id}/scans/${scan.id}/compliance/export`}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-button-primary px-3 text-body-2-medium text-text-white no-underline shadow-xs"
                >
                  <RiDownloadLine className="size-4" aria-hidden />
                  Audit Certificate (.html / PDF)
                </a>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                {(
                  [
                    compliance.frameworks.owasp_top_10,
                    compliance.frameworks.soc2,
                    compliance.frameworks.iso27001,
                  ] as const
                ).map((fw) => (
                  <div
                    key={fw.name}
                    className="flex flex-col justify-between gap-1.5 rounded-xl border border-separator-border border-t-2 border-t-accent-500 bg-background-secondary-default p-3.5"
                  >
                    <div className="text-body-2-medium text-text-secondary">{fw.name}</div>
                    <div className="text-title-1-semibold text-text-primary tabular-nums">{fw.readiness_score}%</div>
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
                  className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default"
                >
                  <div className="flex items-center justify-between border-b border-separator-border bg-background-secondary-default/65 px-4 py-2.5 text-body-2-semibold text-text-primary">
                    <span>{fw.name}</span>
                    <Chip variant="caption" color={fw.verdict.toLowerCase().includes("pass") ? "lime" : "orange"}>
                      {fw.verdict}
                    </Chip>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="bui-table">
                      <thead>
                        <tr>
                          <th>Control</th>
                          <th>Objective</th>
                          <th>Status</th>
                          <th className="text-right">Open Findings</th>
                        </tr>
                      </thead>
                      <tbody>
                        {fw.controls.map((ctrl) => (
                          <tr key={ctrl.control_id}>
                            <td>
                              <code className="font-mono text-caption-1-medium">{ctrl.control_id}</code>
                            </td>
                            <td>
                              <strong className="text-text-primary">{ctrl.title}</strong>
                              <div className="text-caption-1-regular text-text-tertiary">{ctrl.description}</div>
                            </td>
                            <td>
                              <Chip
                                variant="caption"
                                color={ctrl.status === "pass" ? "lime" : ctrl.status === "warn" ? "yellow" : "rose"}
                              >
                                {ctrl.status.toUpperCase()}
                              </Chip>
                            </td>
                            <td className="text-right tabular-nums">{ctrl.finding_count}</td>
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
        <div className="rounded-xl border border-separator-border bg-background-secondary-default p-12">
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
        <div className="flex flex-col gap-3.5">
          {/* Phase 6A Correlation Banner */}
          {(scan.raw_findings_count && scan.raw_findings_count > (scan.correlated_findings_count ?? findings.length)) ||
          (scan.kev_findings_count ?? 0) > 0 ? (
            <DeduplicationCalloutBanner
              rawCount={scan.raw_findings_count || findings.length}
              correlatedCount={scan.correlated_findings_count || findings.length}
              kevCount={scan.kev_findings_count || 0}
            />
          ) : null}

          {/* Side-by-side Bento Intelligence Row: Flow Funnel / Ring Charts (Left) | Constellation Risk Map (Right) */}
          {sorted.length > 0 ? (
            <div className="grid grid-cols-1 gap-3.5 xl:grid-cols-12">
              <div className="xl:col-span-7">
                {(() => {
                  const chartControls = (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(severityFilter !== "all" || (distributionMode === "layers" && searchQuery.trim())) && (
                        <BuiButton
                          type="button"
                          variant="ghost"
                          size="xs"
                          onClick={() => {
                            if (distributionMode === "layers") {
                              setSearchQuery("");
                            } else {
                              setSeverityFilter("all");
                            }
                          }}
                        >
                          Clear
                        </BuiButton>
                      )}
                      <div
                        role="group"
                        aria-label="Distribution breakdown view"
                        className="inline-flex items-center rounded-lg border border-border-button-default bg-background-primary-default p-0.5 shadow-2xs"
                      >
                        {(
                          [
                            { id: "flow", label: "Triage flow" },
                            { id: "severity", label: "Severity" },
                            { id: "layers", label: "Layers" },
                          ] as const
                        ).map((mode) => (
                          <button
                            key={mode.id}
                            type="button"
                            aria-pressed={distributionMode === mode.id}
                            onClick={() => setDistributionMode(mode.id)}
                            className={cx(
                              "cursor-pointer rounded-md border-0 px-2.5 py-1 text-caption-1-medium transition-colors",
                              distributionMode === mode.id
                                ? "bg-background-secondary-default font-semibold text-text-primary shadow-2xs"
                                : "bg-transparent text-text-tertiary hover:text-text-primary",
                            )}
                          >
                            {mode.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  );

                  const aiFooter = aiReport ? (
                    <div className="flex flex-wrap items-center justify-between gap-2.5">
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        <RiSparklingLine className="size-4 shrink-0 text-accent-500" aria-hidden />
                        <p className="m-0 line-clamp-1 text-body-2-regular text-text-secondary">
                          <strong className="font-semibold text-text-primary">AI Summary:</strong>{" "}
                          {aiPreview || "Executive risk analysis and prioritized remediation steps ready."}
                        </p>
                      </div>
                      <BuiButton
                        type="button"
                        variant="secondary"
                        size="xs"
                        trailingIcon={RiArrowRightSLine}
                        onClick={() => setActiveTab("ai")}
                      >
                        Full AI summary
                      </BuiButton>
                    </div>
                  ) : canGenerateAi ? (
                    <div className="flex flex-wrap items-center justify-between gap-2.5">
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        <RiSparklingLine className="size-4 shrink-0 text-accent-500" aria-hidden />
                        <p className="m-0 line-clamp-1 text-body-2-regular text-text-secondary">
                          <strong className="font-semibold text-text-primary">AI Summary:</strong>{" "}
                          {isAiStreaming
                            ? activeAiStream?.detail || "Analyzing scan findings and streaming executive report…"
                            : aiError
                              ? aiError
                              : scan.scan_mode === "rules_only"
                                ? "Not generated yet (this scan ran in Rules-only mode)."
                                : "Executive summary not generated for this scan yet."}
                        </p>
                      </div>
                      <BuiButton
                        type="button"
                        variant="secondary"
                        size="xs"
                        leadingIcon={RiSparklingLine}
                        onClick={() => (isAiStreaming ? setActiveTab("ai") : void generateAiSummary())}
                      >
                        {isAiStreaming ? "Watch live stream" : "Generate AI summary"}
                      </BuiButton>
                    </div>
                  ) : undefined;

                  if (distributionMode === "flow") {
                    return (
                      <BuiFlowFunnelCard
                        title="Severity escalation & exposure"
                        headline={findings.length}
                        delta={critHighCount > 0 ? `${critHighCount} high+` : "Low exposure"}
                        deltaColor={critHighCount > 0 ? "rose" : "lime"}
                        stages={funnelStages}
                        onStageClick={(key) => {
                          if (key === "all") {
                            setSeverityFilter("all");
                          } else {
                            setSeverityFilter((prev) => (prev === key ? "all" : key));
                          }
                        }}
                        controls={chartControls}
                        footer={aiFooter}
                      />
                    );
                  }

                  return (
                    <BuiRingChartCard
                      title={distributionMode === "layers" ? "Security layer coverage" : "Severity breakdown"}
                      headline={findings.length}
                      delta={
                        distributionMode === "layers"
                          ? `${categoryCounts.length} active layers`
                          : critHighCount > 0
                            ? `${critHighCount} high+`
                            : "Low exposure"
                      }
                      deltaColor={distributionMode === "layers" ? "blue" : critHighCount > 0 ? "rose" : "lime"}
                      centerLabel={distributionMode === "layers" ? "Findings" : "Total"}
                      segments={ringSegments}
                      onSegmentClick={(key) => {
                        if (distributionMode === "layers") {
                          if (key === "Other layers") {
                            setSearchQuery("");
                          } else {
                            setSearchQuery((prev) => (prev.trim().toLowerCase() === key.toLowerCase() ? "" : key));
                          }
                        } else {
                          setSeverityFilter((prev) => (prev === key ? "all" : key));
                        }
                      }}
                      controls={chartControls}
                      footer={aiFooter}
                    />
                  );
                })()}
              </div>

              <div className="xl:col-span-5">
                <RiskMatrixCard findings={sorted} selectedCell={matrixCell} onSelectCell={setMatrixCell} />
              </div>
            </div>
          ) : null}

          {/* Findings Table Container */}
          <section className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default">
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
              <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
                <p className="m-0 text-body-semibold text-text-primary">
                  {findings.length === 0 ? "No vulnerabilities found" : "No findings match the active filters"}
                </p>
                <p className="m-0 text-body-2-regular text-text-secondary">
                  {findings.length === 0
                    ? "All active security coverage modules finished cleanly."
                    : "Try clearing search terms or resetting matrix/severity filters."}
                </p>
                {hasActiveFilters && (
                  <BuiButton type="button" variant="secondary" size="small" onClick={resetAllFilters}>
                    Reset filters
                  </BuiButton>
                )}
              </div>
            ) : groupBy !== "none" ? (
              <div className="flex flex-col divide-y divide-separator-border">
                {groupedFindings.map((group) => {
                  const isCollapsed = collapsedGroups[group.key];
                  return (
                    <div key={group.key}>
                      <button
                        type="button"
                        onClick={() => toggleGroup(group.key)}
                        className="flex w-full cursor-pointer items-center justify-between border-0 bg-background-secondary-default/60 px-4 py-2.5 text-left transition-colors hover:bg-background-secondary-default"
                      >
                        <div className="flex items-center gap-2">
                          <RiArrowRightSLine
                            className={cx(
                              "size-4 text-text-tertiary transition-transform duration-150",
                              !isCollapsed && "rotate-90",
                            )}
                            aria-hidden
                          />
                          <strong className="text-body-2-semibold text-text-primary">{group.label}</strong>
                          <Counter>{group.items.length}</Counter>
                        </div>
                        <span className="text-caption-1-medium text-text-secondary">
                          Max Risk: <strong className="text-text-primary tabular-nums">{group.maxRisk.toFixed(1)}</strong>
                        </span>
                      </button>
                      {!isCollapsed ? renderFindingTable(group.items) : null}
                    </div>
                  );
                })}
              </div>
            ) : (
              renderFindingTable(filteredAndSortedFindings)
            )}
          </section>
        </div>
      )}
    </div>
  );

  const drawers = (
    <>
      {/* Export Dropdown Portal */}
      {exportOpen && exportPos
        ? createPortal(
            <div
              ref={exportMenuRef}
              role="menu"
              style={{ top: exportPos.top, left: exportPos.left, width: 212 }}
              className="fixed z-50 rounded-xl border border-separator-border bg-background-primary-default p-1.5 shadow-lg"
            >
              <p className="m-0 px-2.5 py-1 text-caption-1-semibold text-text-tertiary">Export report as</p>
              {EXPORT_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  role="menuitem"
                  onClick={() => runExport(opt.value)}
                  className="flex w-full cursor-pointer items-center rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left text-body-2-medium text-text-primary transition-colors hover:bg-background-secondary-default"
                >
                  {opt.label}
                </button>
              ))}
            </div>,
            document.body,
          )
        : null}

      {/* Slide-Over Finding Inspector Drawer */}
      {selected
        ? createPortal(
            <div className="fixed inset-0 z-50 flex justify-end" role="presentation">
              <button
                type="button"
                aria-label="Close finding inspector"
                onClick={() => setSelected(null)}
                className="fixed inset-0 cursor-pointer border-0 bg-black/45 backdrop-blur-[2px]"
              />
              <aside
                role="dialog"
                aria-modal="true"
                aria-labelledby="finding-drawer-title"
                className="relative z-10 flex h-full w-full max-w-[680px] flex-col border-l border-separator-border bg-background-primary-default text-text-primary shadow-2xl"
              >
                {/* Sticky Drawer Header */}
                <div className="flex items-center justify-between gap-2 border-b border-separator-border bg-background-primary-default px-5 py-3.5">
                  <BuiButton
                    type="button"
                    variant="secondary"
                    size="small"
                    leadingIcon={RiArrowLeftSLine}
                    aria-label="Back to findings"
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

                {/* Drawer Scrollable Body */}
                <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-5">
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] font-semibold tracking-wider text-text-tertiary uppercase">
                        Finding detail
                      </span>
                      <span className="text-text-tertiary">·</span>
                      <Chip variant="caption" color="neutral" className="uppercase">
                        {selected.vuln_family}
                      </Chip>
                      <Chip variant="caption" color={selected.status === "open" ? "neutral" : "lime"} className="capitalize">
                        {selected.status.replace(/_/g, " ")}
                      </Chip>
                    </div>
                    <h2 id="finding-drawer-title" className="m-0 text-title-3-semibold text-text-primary break-words">
                      {sanitizeFindingText(selected.title)}
                    </h2>
                    <Phase6AFindingBadges finding={toPhase6AFinding(selected, scan.project_id)} />
                  </div>

                  {/* Structured 2-Col Metadata Card */}
                  <div className="grid grid-cols-1 gap-3 rounded-xl border border-separator-border bg-background-secondary-default/55 p-3.5 sm:grid-cols-2">
                    <div className="flex flex-col gap-0.5">
                      <span className="text-caption-1-medium text-text-tertiary">Analysis layer</span>
                      <span className="text-body-2-medium text-text-primary">
                        {detectionCategoryLabel(selected.engine, selected.vuln_family)}
                      </span>
                    </div>
                    <div className="flex flex-col gap-0.5">
                      <span className="text-caption-1-medium text-text-tertiary">Rule &amp; taxonomy</span>
                      <span className="font-mono text-caption-1-medium text-text-primary break-all">
                        {sanitizeRuleId(selected.rule_id) || "Standard security check"}
                        {selected.cwe ? ` · ${selected.cwe}` : ""}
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

                  {/* Description */}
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

                  {/* Code Snippet */}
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

                  {/* AI Triage Verdict */}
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

                  {/* Remediation Patch / PR Action */}
                  <div className="flex flex-col gap-3 border-t border-separator-border pt-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h3 className="m-0 text-body-2-semibold text-text-primary">Remediation patch &amp; Pull Request</h3>
                        <p className="m-0 text-caption-1-regular text-text-tertiary">
                          Small verified fixes patch code with a confidence score; complex work shows TODOs and a copyable AI prompt.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <BuiButton
                          type="button"
                          variant="secondary"
                          size="small"
                          leadingIcon={RiCodeSSlashLine}
                          disabled={fixPlanBusy || prBusy}
                          onClick={() => void handleGenerateFixPlan(selected.id)}
                        >
                          {fixPlanBusy ? "Analyzing Fix…" : fixPlan ? "Re-analyze Fix" : "Analyze & Preview Fix"}
                        </BuiButton>
                        {fixPlan?.remediation_kind === "guided_todo" && fixPlan.ai_fix_prompt ? (
                          <BuiButton
                            type="button"
                            variant="primary"
                            size="small"
                            leadingIcon={promptCopied ? RiCheckLine : RiSparklingLine}
                            onClick={() => {
                              void navigator.clipboard.writeText(fixPlan.ai_fix_prompt || "");
                              setPromptCopied(true);
                            }}
                          >
                            {promptCopied ? "Prompt Copied" : "Copy AI Fix Prompt"}
                          </BuiButton>
                        ) : null}
                        <BuiButton
                          type="button"
                          variant={fixPlan?.remediation_kind === "guided_todo" ? "secondary" : "primary"}
                          size="small"
                          leadingIcon={RiGitPullRequestLine}
                          disabled={prBusy || fixPlanBusy || !githubRepoFullName}
                          title={
                            githubRepoFullName
                              ? fixPlan?.remediation_kind === "guided_todo"
                                ? `Open tracking remediation spec PR in ${githubRepoFullName}`
                                : `Create branch & open PR in ${githubRepoFullName}`
                              : "Link a GitHub repository on this project to open Pull Requests"
                          }
                          onClick={() => void handleOpenPullRequest(selected.id)}
                        >
                          {prBusy
                            ? "Opening PR on GitHub…"
                            : selected.remediation_pr_url
                              ? "Re-open / Refresh PR"
                              : fixPlan?.remediation_kind === "guided_todo"
                                ? "Open Spec PR (.md)"
                                : "Open Pull Request"}
                        </BuiButton>
                      </div>
                    </div>

                    {!githubRepoFullName ? (
                      <p className="m-0 text-caption-1-regular text-text-tertiary">
                        GitHub repository not linked on this project — preview/copy the diff below, or attach a repo to open Pull Requests in 1 click.
                      </p>
                    ) : (
                      <GitHubBotInstallPrompt
                        projectId={scan.project_id}
                        repoFullName={githubRepoFullName}
                        variant="inline"
                      />
                    )}

                    {fixPlanError ? (
                      <p className="notice error m-0" role="alert">
                        {fixPlanError}
                      </p>
                    ) : null}

                    {prError ? (
                      <p className="notice error m-0" role="alert">
                        {prError}
                      </p>
                    ) : null}

                    {selected.remediation_pr_url ? (
                      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-status-lime-border bg-status-lime-background/55 px-3.5 py-2.5">
                        <div className="flex min-w-0 flex-col gap-0.5">
                          <div className="flex flex-wrap items-center gap-1.5 text-body-2-semibold text-text-primary">
                            <RiGitPullRequestLine className="size-4 text-status-lime-text" aria-hidden />
                            <span>
                              GitHub Pull Request #{selected.remediation_pr_number ?? prResult?.pr_number}
                            </span>
                            <Chip variant="caption" color="lime" className="capitalize">
                              {selected.remediation_pr_state || prResult?.pr_state || "open"}
                            </Chip>
                            {prResult?.actor_mode === "github_app_bot" ? (
                              <Chip variant="caption" color="purple">
                                veritas-autofix[bot]
                              </Chip>
                            ) : prResult?.actor_mode === "oauth_bot_identity" && prResult?.install_url ? (
                              <a
                                href={prResult.install_url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-accent-500 no-underline hover:underline"
                              >
                                <span>Install veritas-autofix[bot]</span>
                                <RiExternalLinkLine className="size-3" aria-hidden />
                              </a>
                            ) : null}
                          </div>
                          {(selected.remediation_branch || prResult?.branch_name) && (
                            <span className="truncate font-mono text-[11px] text-text-secondary">
                              Branch: {selected.remediation_branch || prResult?.branch_name}
                              {prResult?.target_file ? ` · Updated ${prResult.target_file}` : ""}
                            </span>
                          )}
                        </div>
                        <a
                          href={selected.remediation_pr_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-border-button-default bg-background-primary-default px-3 text-caption-1-semibold text-accent-500 no-underline hover:bg-background-secondary-default"
                        >
                          <span>View PR on GitHub</span>
                          <RiExternalLinkLine className="size-3.5 shrink-0" aria-hidden />
                        </a>
                      </div>
                    ) : null}

                    {fixPlan ? (
                      <div className="overflow-hidden rounded-xl border border-separator-border bg-background-secondary-default/45">
                        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-separator-border px-3.5 py-2.5">
                          <div className="flex min-w-0 flex-1 flex-col gap-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-caption-1-semibold text-text-primary">
                                {fixPlan.pr_title}
                              </span>
                              <Chip
                                variant="caption"
                                color={
                                  fixPlan.remediation_kind === "guided_todo"
                                    ? "orange"
                                    : fixPlan.confidence === "high"
                                      ? "lime"
                                      : fixPlan.confidence === "medium"
                                        ? "yellow"
                                        : "neutral"
                                }
                              >
                                {fixPlan.remediation_kind === "guided_todo"
                                  ? `Guided TODO${fixPlan.confidence_score != null ? ` · ${fixPlan.confidence_score}%` : ""}`
                                  : `${fixPlan.confidence === "high" ? "High" : fixPlan.confidence === "medium" ? "Medium" : "Low"} confidence${fixPlan.confidence_score != null ? ` · ${fixPlan.confidence_score}%` : ""}`}
                              </Chip>
                              {fixPlan.diff_verified ? (
                                <Chip variant="caption" color="cyan" className="gap-1">
                                  <RiShieldCheckLine className="size-3" aria-hidden />
                                  Dry-run verified
                                </Chip>
                              ) : null}
                            </div>
                            {fixPlan.confidence_reason ? (
                              <span className="text-caption-1-regular text-text-secondary">
                                {fixPlan.confidence_reason}
                              </span>
                            ) : null}
                            <span className="text-caption-1-medium text-text-secondary">
                              {fixPlan.target_file ? (
                                <>
                                  Target: <code className="font-mono text-text-primary">{fixPlan.target_file}</code> ·{" "}
                                </>
                              ) : null}
                              Branch: <code className="font-mono text-accent-500">{fixPlan.branch_name}</code>
                            </span>
                            {fixPlan.remediation_kind !== "guided_todo" ? (
                              <span className="truncate font-mono text-[11px] text-text-tertiary">
                                Commit: {fixPlan.commit_message}
                              </span>
                            ) : null}
                          </div>
                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            {fixPlan.ai_fix_prompt ? (
                              <BuiButton
                                type="button"
                                variant={fixPlan.remediation_kind === "guided_todo" ? "primary" : "secondary"}
                                size="xs"
                                leadingIcon={promptCopied ? RiCheckLine : RiSparklingLine}
                                onClick={() => {
                                  void navigator.clipboard.writeText(fixPlan.ai_fix_prompt || "");
                                  setPromptCopied(true);
                                }}
                              >
                                {promptCopied ? "Prompt Copied" : "Copy AI Prompt"}
                              </BuiButton>
                            ) : null}
                            {fixPlan.remediation_kind !== "guided_todo" ? (
                              <BuiButton
                                type="button"
                                variant="secondary"
                                size="xs"
                                leadingIcon={diffCopied ? RiCheckLine : RiFileCopyLine}
                                onClick={() => {
                                  void navigator.clipboard.writeText(fixPlan.unified_diff);
                                  setDiffCopied(true);
                                }}
                              >
                                {diffCopied ? "Copied" : "Copy Unified Diff"}
                              </BuiButton>
                            ) : null}
                          </div>
                        </div>

                        {fixPlan.remediation_kind === "guided_todo" ? (
                          <div className="flex flex-col gap-3 bg-background-primary-default p-3.5">
                            {fixPlan.todo_steps && fixPlan.todo_steps.length > 0 ? (
                              <div className="flex flex-col gap-1.5">
                                <span className="text-caption-1-semibold text-text-primary">
                                  Remediation TODO Checklist
                                </span>
                                <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
                                  {fixPlan.todo_steps.map((step, idx) => {
                                    const checked = Boolean(todoChecked[idx]);
                                    return (
                                      <li key={`${idx}-${step.slice(0, 24)}`}>
                                        <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-separator-border bg-background-secondary-default/45 px-2.5 py-2 text-caption-1-regular text-text-primary transition-colors hover:bg-background-secondary-default/80">
                                          <input
                                            type="checkbox"
                                            className="mt-0.5 size-3.5 shrink-0 accent-accent-500"
                                            checked={checked}
                                            onChange={() =>
                                              setTodoChecked((prev) => ({ ...prev, [idx]: !prev[idx] }))
                                            }
                                          />
                                          <span className={checked ? "line-through text-text-tertiary" : ""}>
                                            {step}
                                          </span>
                                        </label>
                                      </li>
                                    );
                                  })}
                                </ul>
                              </div>
                            ) : null}

                            {fixPlan.ai_fix_prompt ? (
                              <div className="flex flex-col gap-1.5">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="text-caption-1-semibold text-text-primary">
                                    Prompt for Cursor / Claude Code / Copilot
                                  </span>
                                  <BuiButton
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    leadingIcon={promptCopied ? RiCheckLine : RiFileCopyLine}
                                    onClick={() => {
                                      void navigator.clipboard.writeText(fixPlan.ai_fix_prompt || "");
                                      setPromptCopied(true);
                                    }}
                                  >
                                    {promptCopied ? "Copied" : "Copy prompt"}
                                  </BuiButton>
                                </div>
                                <pre className="m-0 max-h-56 overflow-y-auto rounded-lg border border-separator-border bg-background-secondary-default/65 p-3 font-mono text-[11px] leading-relaxed text-text-primary whitespace-pre-wrap">
                                  {fixPlan.ai_fix_prompt}
                                </pre>
                              </div>
                            ) : null}
                          </div>
                        ) : (
                          <pre className="m-0 overflow-x-auto bg-background-primary-default p-3.5 font-mono text-caption-1-regular leading-relaxed text-text-primary whitespace-pre-wrap">
                            {fixPlan.unified_diff}
                          </pre>
                        )}
                      </div>
                    ) : null}
                  </div>
                </div>
              </aside>
            </div>,
            document.body,
          )
        : null}

      {/* Share Report Modal */}
      {shareOpen
        ? createPortal(
            <div className="modal-root share-sheet-root" role="presentation">
              <button
                type="button"
                className="modal-backdrop"
                aria-label="Close share"
                onClick={() => setShareOpen(false)}
              />
              <div className="modal-panel share-sheet" role="dialog" aria-modal="true" aria-labelledby="share-report-title">
                <div className="modal-head">
                  <div>
                    <p className="modal-kicker">Share read-only</p>
                    <h2 id="share-report-title">Share report</h2>
                    <p className="m-0 text-caption-1-regular text-text-secondary">{caption}</p>
                  </div>
                  <button
                    type="button"
                    className="modal-close"
                    aria-label="Close"
                    onClick={() => setShareOpen(false)}
                  >
                    <RiCloseLine className="size-4" aria-hidden />
                  </button>
                </div>
                <div className="pt-2">
                  {shareBusy ? <LoadingMark size="sm" label="Creating share link…" /> : null}
                  {shareError ? (
                    <p className="notice error" role="alert">
                      {shareError}
                    </p>
                  ) : null}
                  {shareUrl ? (
                    <div className="flex items-center gap-2">
                      <input
                        className="h-9 min-w-0 flex-1 rounded-lg border border-border-button-default bg-background-secondary-default/55 px-2.5 font-mono text-caption-1-regular text-text-primary outline-none focus:border-accent-500"
                        type="text"
                        readOnly
                        value={shareUrl}
                        aria-label="Share link"
                        onFocus={(e) => e.currentTarget.select()}
                      />
                      <BuiButton
                        type="button"
                        variant="primary"
                        leadingIcon={copied ? RiCheckLine : RiFileCopyLine}
                        onClick={() => void copyShare()}
                      >
                        {copied ? "Copied" : "Copy"}
                      </BuiButton>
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
        <div className="projects-wrap">{reportContent}</div>
        {drawers}
      </main>
    );
  }

  return createPortal(
    <div className="fixed inset-0 z-40 flex items-center justify-center p-3 sm:p-5" role="presentation">
      <button
        type="button"
        aria-label="Close dialog"
        onClick={onClose}
        className="fixed inset-0 cursor-pointer border-0 bg-black/50 backdrop-blur-[2px]"
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="scan-report-title"
        className="relative z-10 h-[min(94vh,100%)] w-full max-w-[1440px] overflow-y-auto rounded-2xl border border-separator-border bg-background-full p-4 sm:p-6 shadow-2xl"
      >
        {reportContent}
      </div>
      {drawers}
    </div>,
    document.body,
  );
}
