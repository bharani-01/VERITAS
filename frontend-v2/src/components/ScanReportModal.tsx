import { useEffect, useMemo, useRef, useState } from "react";
import {
  RiAlarmWarningLine,
  RiArrowDownSLine,
  RiArrowLeftSLine,
  RiArrowRightSLine,
  RiBugLine,
  RiCodeSSlashLine,
  RiDownloadLine,
  RiExternalLinkLine,
  RiFileShield2Line,
  RiGitBranchLine,
  RiGitCommitLine,
  RiGitPullRequestLine,
  RiRadarLine,
  RiRefreshLine,
  RiShareLine,
  RiShieldCheckLine,
  RiSparklingLine,
  RiStackLine,
} from "@remixicon/react";
import { GitHubBotInstallPrompt } from "@/components/GitHubBotInstallPrompt";
import {
  FindingsToolbar,
  type FindingGroupKey,
  type FindingSortKey,
  type ThreatIntelFilter,
} from "@/components/scan/FindingsToolbar";
import {
  DeduplicationCalloutBanner,
  Phase6AFindingBadges,
  type Phase6AExtendedFinding,
} from "@/components/scan/Phase6AFindingBadges";
import { ScanSbomTab } from "@/components/scan/ScanSbomTab";
import { ScanTimelineBar } from "@/components/ScanTimelineBar";
import {
  ActionMenu,
  AiBadge,
  AlertBanner,
  Badge,
  Button,
  ChartFrame,
  CodeViewer,
  ComplianceScoreCard,
  ConfirmButton,
  CopyButton,
  Counter,
  DataTableCard,
  DonutDistributionChart,
  EmptyState,
  KpiGrid,
  LottieLoader,
  MarkdownReport,
  Modal,
  PageHeader,
  PageLoader,
  Panel,
  PipelineFunnelChart,
  RiskMatrixChart,
  SegmentedSwitch,
  SelectField,
  SeverityBadge,
  SlideDrawer,
  Spinner,
  StatusDot,
  Tabs,
  TextArea,
  UnifiedDiffViewer,
  computeFindingRiskCell,
  useToast,
  type BadgeTone,
  type DonutSegment,
  type FlowStage,
  type KpiItem,
  type RiskCellCoord,
} from "@/design-system";
import {
  consumeAiSummaryStream,
  initialAiStreamState,
  reduceAiStreamState,
  type AiLiveStreamState,
} from "@/lib/aiStream";
import { api } from "@/lib/api";
import { formatStatus } from "@/lib/avatars";
import {
  detectionCategoryLabel,
  sanitizeFindingText,
  sanitizeRuleId,
} from "@/lib/detectionLabels";
import { githubBlobUrl, githubCommitUrl } from "@/lib/githubLinks";
import { exportScanReport, sortFindingsByRisk, type ExportFormat } from "@/lib/reportExport";
import { formatScanDuration, scanHeadline, shortCommit } from "@/lib/scanDisplay";
import { formatLocalDateTime } from "@/lib/time";
import type {
  Finding,
  FindingFixPlan,
  FindingFixPrResult,
  Scan,
  ScanComplianceResponse,
} from "@/lib/workspace";
import { cx } from "@/utils/cx";

type Props = {
  variant?: "modal" | "page";
  scan: Scan;
  findings: Finding[];
  projectName?: string;
  githubRepoFullName?: string | null;
  loading?: boolean;
  cancelBusy?: boolean;
  wsAiState?: AiLiveStreamState | null;
  onClose: () => void;
  onShared?: (scan: Scan) => void;
  onScanUpdated?: (scan: Scan) => void;
  onFindingsChange?: (findings: Finding[]) => void;
  onCancelScan?: () => void;
};

const EXPORT_OPTIONS: { id: ExportFormat; label: string }[] = [
  { id: "md", label: "Markdown (.md)" },
  { id: "json", label: "JSON (.json)" },
  { id: "csv", label: "CSV (.csv)" },
  { id: "html", label: "HTML (.html)" },
  { id: "sarif", label: "SARIF (.sarif)" },
];

const SEVERITY_FUNNEL_META: Array<{ key: string; label: string; color: string }> = [
  { key: "critical", label: "Critical", color: "var(--sev-crit-bar)" },
  { key: "high", label: "High", color: "var(--sev-high-bar)" },
  { key: "medium", label: "Medium", color: "var(--sev-med-bar)" },
  { key: "low", label: "Low", color: "var(--sev-low-bar)" },
  { key: "info", label: "Info", color: "var(--chart-track)" },
];

const LAYER_COLORS = [
  "var(--chart-1)",
  "var(--chart-2)",
  "var(--chart-3)",
  "var(--chart-4)",
  "var(--chart-5)",
];

function scanStatusTone(status: string): "green" | "yellow" | "blue" | "rose" | "neutral" {
  const s = status.toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "blue";
}

function statusBadgeTone(status: string): BadgeTone {
  const s = status.toLowerCase();
  if (s === "fixed") return "success";
  if (s === "false_positive") return "neutral";
  if (s === "triage") return "medium";
  return "critical";
}

function toPhase6AFinding(f: Finding, _scanProjectId: string): Phase6AExtendedFinding {
  const extra = f as unknown as Record<string, unknown>;
  return {
    matched_engines: f.matched_engines || (f.engine ? [f.engine] : []),
    engine_count: f.engine_count || f.matched_engines?.length || 1,
    epss_score: f.epss_score ?? undefined,
    is_kev: Boolean(f.is_kev),
    exploit_available: Boolean(extra.exploit_available),
    compliance_tags: Array.isArray(extra.compliance_tags) ? (extra.compliance_tags as string[]) : [],
    sla_due_at: f.sla_due_at ?? undefined,
    sla_breached: Boolean(f.sla_breached),
  };
}

function extractAiPreview(md: string): string {
  const cleaned = sanitizeFindingText(md);
  for (const raw of cleaned.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith("```") || line.startsWith("---")) continue;
    const plain = line.replace(/^[-*]\s+/, "").replace(/\*\*/g, "").replace(/`/g, "");
    if (plain.length >= 24) return plain;
  }
  return "";
}

export function ScanReportModal({
  variant = "modal",
  scan,
  findings,
  projectName,
  githubRepoFullName,
  loading = false,
  cancelBusy = false,
  wsAiState = null,
  onClose,
  onShared,
  onScanUpdated,
  onFindingsChange,
  onCancelScan,
}: Props) {
  const { push } = useToast();
  const [selected, setSelected] = useState<Finding | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [threatFilter, setThreatFilter] = useState<ThreatIntelFilter>("all");
  const [matrixCell, setMatrixCell] = useState<RiskCellCoord | null>(null);
  const [sortBy, setSortBy] = useState<FindingSortKey>("priority_desc");
  const [groupBy, setGroupBy] = useState<FindingGroupKey>("none");
  const [distributionMode, setDistributionMode] = useState<"flow" | "severity" | "layers">("flow");
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});

  const scanShareUrl = (scan as unknown as { share_url?: string | null }).share_url || "";
  const resolvedInitialShareUrl =
    scanShareUrl ||
    (scan.share_token && typeof window !== "undefined"
      ? `${window.location.origin}/report/${scan.share_token}`
      : "");
  const [shareOpen, setShareOpen] = useState(false);
  const [shareUrl, setShareUrl] = useState(resolvedInitialShareUrl);
  const [shareBusy, setShareBusy] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<"findings" | "ai" | "sbom" | "compliance">("findings");
  const [compliance, setCompliance] = useState<ScanComplianceResponse | null>(null);
  const [complianceLoading, setComplianceLoading] = useState(false);
  const [complianceError, setComplianceError] = useState<string | null>(null);

  const [fixPlan, setFixPlan] = useState<FindingFixPlan | null>(null);
  const [fixPlanBusy, setFixPlanBusy] = useState(false);
  const [fixPlanError, setFixPlanError] = useState<string | null>(null);
  const [prBusy, setPrBusy] = useState(false);
  const [prError, setPrError] = useState<string | null>(null);
  const [prResult, setPrResult] = useState<FindingFixPrResult | null>(null);
  const [todoChecked, setTodoChecked] = useState<Record<number, boolean>>({});

  // Finding workflow / suppression drawer controls
  const [statusBusy, setStatusBusy] = useState(false);
  const [suppressOpen, setSuppressOpen] = useState(false);
  const [suppressType, setSuppressType] = useState<
    "false_positive" | "risk_accepted" | "compensating_control"
  >("false_positive");
  const [suppressJustification, setSuppressJustification] = useState("");
  const [requestApproval, setRequestApproval] = useState(false);
  const [suppressBusy, setSuppressBusy] = useState(false);
  const [workflowError, setWorkflowError] = useState<string | null>(null);

  const [aiReportOverride, setAiReportOverride] = useState<string | null | undefined>(undefined);
  const [aiBusy, setAiBusy] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [sseAiState, setSseAiState] = useState<AiLiveStreamState | null>(null);

  const aiAbortRef = useRef<AbortController | null>(null);
  const wasScanningRef = useRef(false);

  const scanning = scan.status === "queued" || scan.status === "running";
  const canGenerateAi = !scanning && scan.status !== "cancelled";
  const findingsSoFar = scan.progress?.findings_so_far ?? 0;
  const [lingerTimeline, setLingerTimeline] = useState(false);

  useEffect(() => {
    wasScanningRef.current = false;
    setLingerTimeline(false);
  }, [scan.id]);

  useEffect(() => {
    if (scanning) {
      wasScanningRef.current = true;
      setLingerTimeline(true);
      return;
    }
    if (wasScanningRef.current) {
      const timer = window.setTimeout(() => {
        setLingerTimeline(false);
        wasScanningRef.current = false;
      }, 3500);
      return () => window.clearTimeout(timer);
    }
  }, [scanning, scan.id]);

  useEffect(() => {
    const nextUrl =
      scanShareUrl ||
      (scan.share_token && typeof window !== "undefined"
        ? `${window.location.origin}/report/${scan.share_token}`
        : "");
    setShareUrl(nextUrl);
  }, [scan.id, scanShareUrl, scan.share_token]);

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
    const hasWs = Boolean(
      wsAiState &&
        (wsAiState.streamId || wsAiState.lastSeq >= 0 || wsAiState.streaming || wsAiState.draftMarkdown),
    );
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
  const aiReport = isAiStreaming ? liveDraftReport || persistedAiReport : persistedAiReport || liveDraftReport;
  const showStreamingMarkdown = Boolean(isAiStreaming && liveDraftReport);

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
        if (!cancelled) setComplianceError(err.message || "Could not evaluate compliance scorecard.");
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
    const counts = new Map<string, number>();
    for (const f of findings) {
      const label = detectionCategoryLabel(f.engine, f.vuln_family);
      counts.set(label, (counts.get(label) || 0) + 1);
    }
    const entries = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    if (entries.length <= 5) return entries;
    const head = entries.slice(0, 4);
    const tail = entries.slice(4).reduce((s, [, c]) => s + c, 0);
    return [...head, ["Other layers", tail] as [string, number]];
  }, [findings]);

  const computedMaxRisk = useMemo(() => {
    const fromSummary = scan.risk_summary?.max_risk ?? scan.summary?.max_risk;
    if (typeof fromSummary === "number" && !Number.isNaN(fromSummary)) return fromSummary.toFixed(1);
    if (!findings.length) return "0.0";
    const maxVal = Math.max(
      ...findings.map((f) =>
        Math.max(
          typeof f.effective_priority_score === "number" ? f.effective_priority_score : 0,
          typeof f.risk_score === "number" ? f.risk_score : 0,
        ),
      ),
    );
    return maxVal > 0 ? maxVal.toFixed(1) : "0.0";
  }, [scan.risk_summary, scan.summary, findings]);

  const filteredAndSortedFindings = useMemo(() => {
    let list = [...findings];
    if (matrixCell) {
      list = list.filter((f) => {
        const cell = computeFindingRiskCell(f);
        return cell.likelihood === matrixCell.likelihood && cell.impact === matrixCell.impact;
      });
    }
    if (threatFilter === "kev") list = list.filter((f) => f.is_kev);
    else if (threatFilter === "high_epss") list = list.filter((f) => (f.epss_score ?? 0) >= 0.1);
    else if (threatFilter === "multi_engine") list = list.filter((f) => (f.engine_count ?? 1) >= 2);
    else if (threatFilter === "license") {
      list = list.filter((f) => f.vuln_family === "license" || f.engine === "trivy_license");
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

    const sevWeight: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
    const getSev = (s?: string | null) => sevWeight[(s || "").toLowerCase()] || 0;

    list.sort((a, b) => {
      switch (sortBy) {
        case "risk_desc":
          return (b.risk_score || 0) - (a.risk_score || 0);
        case "risk_asc":
          return (a.risk_score || 0) - (b.risk_score || 0);
        case "priority_desc":
          return (b.effective_priority_score ?? b.risk_score ?? 0) - (a.effective_priority_score ?? a.risk_score ?? 0);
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
        default:
          return (b.risk_score || 0) - (a.risk_score || 0);
      }
    });
    return list;
  }, [findings, matrixCell, threatFilter, severityFilter, searchQuery, sortBy]);

  const groupedFindings = useMemo(() => {
    if (groupBy === "none") return [];
    const sevWeight: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
    const map = new Map<string, { label: string; items: Finding[]; order: number }>();

    for (const f of filteredAndSortedFindings) {
      let key = "other";
      let label = "Other";
      let order = 99;
      if (groupBy === "severity") {
        key = (f.severity || "info").toLowerCase();
        label = `${key[0].toUpperCase()}${key.slice(1)} Severity`;
        order = 10 - (sevWeight[key] || 0);
      } else if (groupBy === "category") {
        label = detectionCategoryLabel(f.engine, f.vuln_family);
        key = label.toLowerCase();
        order = 1;
      } else if (groupBy === "status") {
        key = f.status.toLowerCase();
        label = key.replace(/_/g, " ");
        order = key === "open" ? 1 : key === "triage" ? 2 : key === "fixed" ? 3 : 4;
      }
      const bucket = map.get(key) || { label, items: [], order };
      bucket.items.push(f);
      map.set(key, bucket);
    }

    return [...map.entries()]
      .sort((a, b) => (a[1].order !== b[1].order ? a[1].order - b[1].order : a[1].label.localeCompare(b[1].label)))
      .map(([key, bucket]) => ({ key, ...bucket }));
  }, [filteredAndSortedFindings, groupBy]);

  const hasActiveFilters = Boolean(
    searchQuery.trim() || severityFilter !== "all" || threatFilter !== "all" || matrixCell,
  );

  function resetAllFilters() {
    setSearchQuery("");
    setSeverityFilter("all");
    setThreatFilter("all");
    setMatrixCell(null);
  }

  async function openShare(forceCreate = false) {
    setShareOpen(true);
    setShareError(null);
    if (shareUrl && !forceCreate) return;
    setShareBusy(true);
    try {
      const res = await api<{ share_url?: string; share_token?: string; scan: Scan }>(
        `/workspace/scans/${scan.id}/share`,
        {
          method: "POST",
        },
      );
      const nextUrl =
        res.share_url ||
        (res.share_token && typeof window !== "undefined"
          ? `${window.location.origin}/report/${res.share_token}`
          : res.scan?.share_token && typeof window !== "undefined"
            ? `${window.location.origin}/report/${res.scan.share_token}`
            : "");
      if (nextUrl) {
        setShareUrl(nextUrl);
      } else {
        setShareError("Share link response did not include a URL.");
      }
      onShared?.(res.scan);
    } catch (err) {
      setShareError((err as Error).message || "Could not create share link.");
    } finally {
      setShareBusy(false);
    }
  }

  async function revokeShare() {
    setShareBusy(true);
    setShareError(null);
    try {
      const res = await api<{ scan: Scan }>(`/workspace/scans/${scan.id}/share`, { method: "DELETE" });
      setShareUrl("");
      onShared?.(res.scan);
      push("Share link revoked", "info");
    } catch (err) {
      setShareError((err as Error).message || "Could not revoke share link.");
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
      if (nextMd) setAiReportOverride(nextMd);
      if (res.scan) onScanUpdated?.(res.scan);
      if (onFindingsChange) {
        try {
          const fRes = await api<{ items: Finding[] }>(`/workspace/scans/${scan.id}/findings`);
          onFindingsChange(fRes.items);
        } catch {
          /* retain existing findings */
        }
      }
      push("AI executive summary complete", "success");
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      setAiError((err as Error).message || "Could not generate AI Executive Summary.");
    } finally {
      if (aiAbortRef.current === controller) aiAbortRef.current = null;
      setAiBusy(false);
    }
  }

  function openFindingDrawer(finding: Finding) {
    setSelected(finding);
    setFixPlan(null);
    setFixPlanError(null);
    setPrResult(null);
    setPrError(null);
    setTodoChecked({});
    setSuppressOpen(false);
    setSuppressJustification("");
    setWorkflowError(null);
  }

  function applyUpdatedFinding(updated: Finding) {
    setSelected((prev) => (prev && prev.id === updated.id ? { ...prev, ...updated } : prev));
    if (onFindingsChange) {
      onFindingsChange(findings.map((item) => (item.id === updated.id ? { ...item, ...updated } : item)));
    }
  }

  async function handleStatusChange(findingId: string, nextStatus: string) {
    setStatusBusy(true);
    setWorkflowError(null);
    try {
      const res = await api<{ finding: Finding }>(`/workspace/findings/${findingId}`, {
        method: "PATCH",
        body: JSON.stringify({ status: nextStatus }),
      });
      applyUpdatedFinding(res.finding);
      push(`Finding marked ${nextStatus.replace(/_/g, " ")}`, "success");
    } catch (err) {
      setWorkflowError((err as Error).message || "Could not update finding status.");
    } finally {
      setStatusBusy(false);
    }
  }

  async function handleSubmitSuppression() {
    if (!selected) return;
    setSuppressBusy(true);
    setWorkflowError(null);
    try {
      const res = await api<{ finding: Finding }>(`/workspace/findings/${selected.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          status: suppressType === "false_positive" ? "false_positive" : "triage",
          suppress: true,
          suppression_type: suppressType,
          justification: suppressJustification.trim() || undefined,
          reason: suppressJustification.trim() || suppressType,
          request_approval: requestApproval,
        }),
      });
      applyUpdatedFinding(res.finding);
      setSuppressOpen(false);
      push(
        requestApproval ? "Suppression sent for 2-person approval" : "Finding suppressed",
        "success",
      );
    } catch (err) {
      setWorkflowError((err as Error).message || "Could not suppress finding.");
    } finally {
      setSuppressBusy(false);
    }
  }

  async function handleGenerateFixPlan(findingId: string) {
    setFixPlanBusy(true);
    setFixPlanError(null);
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
      if (res.finding) applyUpdatedFinding(res.finding);
      push("Pull Request opened on GitHub", "success");
    } catch (err) {
      setPrError((err as Error).message || "Could not create GitHub Pull Request.");
    } finally {
      setPrBusy(false);
    }
  }

  const resolvedProjectName = projectName || scan.project_name || "Scan report";
  const commitDisplay = shortCommit(scan.commit_short, scan.commit_sha);
  const commitHref = commitDisplay ? githubCommitUrl(githubRepoFullName, scan.commit_sha || commitDisplay) : null;
  const blobHref = selected
    ? githubBlobUrl(githubRepoFullName, scan.commit_sha || scan.commit_short, selected.file_path, selected.line_start)
    : null;

  const critHighCount = (severityCounts.critical || 0) + (severityCounts.high || 0);
  const openCount = findings.filter((f) => f.status === "open").length;
  const kevCount = findings.filter((f) => f.is_kev).length;
  const aiPreview = aiReport ? extractAiPreview(aiReport) : "";

  const funnelStages = useMemo<FlowStage[]>(() => {
    const total = Math.max(1, findings.length);
    return SEVERITY_FUNNEL_META.map((m) => {
      const value = severityCounts[m.key] || 0;
      return {
        key: m.key,
        label: m.label,
        value,
        percent: Math.round((value / total) * 100),
        color: m.color,
        active: severityFilter === m.key,
      };
    });
  }, [findings.length, severityCounts, severityFilter]);

  const ringSegments = useMemo<DonutSegment[]>(() => {
    if (distributionMode === "layers") {
      return categoryCounts.map(([label, value], i) => ({
        key: label,
        label,
        value,
        color: LAYER_COLORS[i % LAYER_COLORS.length],
      }));
    }
    return SEVERITY_FUNNEL_META.map((m) => ({
      key: m.key,
      label: m.label,
      value: severityCounts[m.key] || 0,
      color: m.color,
    }));
  }, [distributionMode, categoryCounts, severityCounts]);

  const pendingResults = scanning && findings.length === 0;
  const pipelineSteps = scan.progress?.steps || [];
  const completedStagesCount = pipelineSteps.filter(
    (s) => s.status === "completed" || s.status === "skipped",
  ).length;

  const kpiItems: KpiItem[] = [
    {
      label: "Total findings",
      value: scanning ? findingsSoFar : findings.length,
      icon: RiBugLine,
      delta: scanning ? "Live" : findings.length === 0 ? "Clean" : `${openCount} open`,
      deltaTone: scanning ? "medium" : findings.length === 0 ? "success" : "neutral",
      subtitle: formatScanDuration(scan),
    },
    {
      label: "Critical & High",
      value: critHighCount,
      icon: RiAlarmWarningLine,
      delta: pendingResults
        ? "Pending"
        : severityCounts.critical
          ? `${severityCounts.critical} critical`
          : "No critical",
      deltaTone: pendingResults ? "neutral" : critHighCount > 0 ? "critical" : "success",
    },
    {
      label: "Active Exploit (KEV)",
      value: kevCount,
      icon: RiRadarLine,
      delta: pendingResults ? "Pending" : kevCount > 0 ? "Prioritize fix" : "None detected",
      deltaTone: pendingResults ? "neutral" : kevCount > 0 ? "critical" : "neutral",
    },
    {
      label: "Peak Risk Score",
      value: computedMaxRisk,
      icon: RiShieldCheckLine,
      subtitle: pendingResults
        ? "Calculating…"
        : scan.summary?.policy_failed
          ? "Policy gate failed"
          : "Out of 10.0",
      deltaTone: !pendingResults && scan.summary?.policy_failed ? "critical" : "neutral",
    },
  ];

  const reportBody = (
    <div className="flex flex-col gap-5">
      <PageHeader
        breadcrumbs={
          variant === "page"
            ? [
                { label: "Projects", to: "/user/projects" },
                { label: resolvedProjectName, to: `/user/projects/${scan.project_id}` },
                { label: scanHeadline(scan) },
              ]
            : undefined
        }
        title={
          <span className="flex flex-wrap items-center gap-2.5">
            <span>{resolvedProjectName}</span>
            <StatusDot tone={scanStatusTone(scan.status)} pulse={scanning} label={formatStatus(scan.status)} />
          </span>
        }
        subtitle={
          <span className="flex flex-wrap items-center gap-2">
            {scan.ref ? (
              <span className="inline-flex items-center gap-1 font-mono text-[12px] text-[var(--text-secondary)]">
                <RiGitBranchLine className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
                {scan.ref}
              </span>
            ) : null}
            {commitDisplay ? (
              <span className="inline-flex items-center gap-1">
                {commitHref ? (
                  <a
                    href={commitHref}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-[12px] text-[var(--text-accent)] no-underline hover:underline"
                  >
                    <RiGitCommitLine className="size-3.5" aria-hidden="true" />
                    {commitDisplay}
                  </a>
                ) : (
                  <code className="font-mono text-[12px] text-[var(--text-primary)]">{commitDisplay}</code>
                )}
                <CopyButton value={scan.commit_sha || commitDisplay} label="SHA" />
              </span>
            ) : null}
            {scan.commit_message ? <span className="max-w-[44ch] truncate">— {scan.commit_message}</span> : null}
            {scan.created_at ? <span>· {formatLocalDateTime(scan.created_at)}</span> : null}
          </span>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {variant === "page" ? (
              <Button type="button" variant="secondary" leadingIcon={RiArrowLeftSLine} onClick={onClose}>
                Back to project
              </Button>
            ) : null}
            {scanning && onCancelScan ? (
              <ConfirmButton
                variant="danger"
                confirmLabel="Confirm cancel"
                loading={cancelBusy || Boolean(scan.cancel_requested)}
                onConfirm={onCancelScan}
              >
                Cancel scan
              </ConfirmButton>
            ) : null}
            <ActionMenu
              ariaLabel="Export scan report"
              trigger={
                <Button
                  type="button"
                  variant="secondary"
                  leadingIcon={RiDownloadLine}
                  trailingIcon={RiArrowDownSLine}
                  disabled={loading || pendingResults}
                >
                  Export
                </Button>
              }
              items={EXPORT_OPTIONS.map((o) => ({ id: o.id, label: o.label }))}
              onAction={(fmt) => exportScanReport(fmt as ExportFormat, scan, sorted, resolvedProjectName)}
            />
            <Button type="button" variant="primary" leadingIcon={RiShareLine} onClick={() => void openShare()}>
              Share
            </Button>
          </div>
        }
      />

      <KpiGrid items={kpiItems} />

      {/* Live Step-by-Step Scan Execution Timeline (auto-hides ~3.5s after completion) */}
      {scanning || lingerTimeline ? (
        <ScanTimelineBar scan={scan} closingSoon={!scanning && lingerTimeline} />
      ) : null}

      {/* Report Tabs + Results — hidden while scan is running before final findings are persisted */}
      {pendingResults ? (
        <div
          role="status"
          aria-live="polite"
          className="flex flex-col items-center justify-center gap-4 rounded-[8px] border border-dashed border-[var(--border-strong)] bg-[var(--bg-subtle)]/40 px-6 py-14 text-center"
        >
          <LottieLoader variant="scan" size="sm" />
          <div className="flex flex-col items-center gap-1.5">
            <h2 className="m-0 text-[16px] font-semibold text-[var(--text-primary)]">
              {scan.status === "queued" ? "Preparing scan workspace…" : "Security scan in progress"}
            </h2>
            <p className="m-0 max-w-lg text-[13px] leading-relaxed text-[var(--text-muted)]">
              Analyzers are inspecting source files, dependencies, secrets, and configuration. Findings, SBOM &amp; licenses, compliance checks, and AI executive summary will populate automatically once complete.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-2 font-mono text-[11.5px] text-[var(--text-muted)]">
            {pipelineSteps.length > 0 ? (
              <>
                <span>
                  {completedStagesCount} / {pipelineSteps.length} stages complete
                </span>
                <span aria-hidden="true">·</span>
              </>
            ) : null}
            <span>
              {findingsSoFar > 0
                ? `${findingsSoFar} potential ${findingsSoFar === 1 ? "issue" : "issues"} flagged so far`
                : "Analyzing repository"}
            </span>
            <span aria-hidden="true">·</span>
            <span>Results populate automatically</span>
          </div>
        </div>
      ) : (
        <>
          <Tabs
            ariaLabel="Scan report sections"
            value={activeTab}
            onChange={setActiveTab}
            items={[
              { id: "findings", label: "Findings", count: findings.length, icon: <RiBugLine className="size-3.5" aria-hidden="true" /> },
              { id: "ai", label: "AI Executive Summary", icon: <RiSparklingLine className="size-3.5" aria-hidden="true" /> },
              { id: "sbom", label: "SBOM & Licenses", icon: <RiStackLine className="size-3.5" aria-hidden="true" /> },
              { id: "compliance", label: "Compliance & SLA", icon: <RiFileShield2Line className="size-3.5" aria-hidden="true" /> },
            ]}
          />

      {activeTab === "ai" ? (
        aiReport || isAiStreaming ? (
          <Panel calibrated className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <AiBadge>{isAiStreaming ? "Streaming Live" : "VERITAS AI"}</AiBadge>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  AI Executive Security Report
                </h2>
              </div>
              {canGenerateAi ? (
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  leadingIcon={RiRefreshLine}
                  loading={isAiStreaming}
                  onClick={() => void generateAiSummary()}
                >
                  Regenerate
                </Button>
              ) : null}
            </div>

            {isAiStreaming ? (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-3.5 py-2.5">
                <span className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
                  <Spinner size="xs" />
                  {activeAiStream?.detail || "Analyzing findings & generating remediations…"}
                </span>
                <div className="flex items-center gap-1.5">
                  {typeof activeAiStream?.inspected === "number" &&
                  typeof activeAiStream?.totalFindings === "number" &&
                  activeAiStream.totalFindings > 0 ? (
                    <Badge size="sm" tone="low" mono>
                      {activeAiStream.inspected}/{activeAiStream.totalFindings}
                    </Badge>
                  ) : null}
                  {typeof activeAiStream?.savedFixes === "number" && activeAiStream.savedFixes > 0 ? (
                    <Badge size="sm" tone="success" mono>
                      {activeAiStream.savedFixes} fixes saved
                    </Badge>
                  ) : null}
                </div>
              </div>
            ) : null}

            {aiError ? <AlertBanner tone="error">{aiError}</AlertBanner> : null}

            <div className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 sm:p-5">
              {showStreamingMarkdown && liveDraftReport ? (
                <MarkdownReport content={liveDraftReport} />
              ) : isAiStreaming && !aiReport ? (
                <p className="m-0 text-[13px] text-[var(--text-muted)]">
                  Investigating findings across security layers — tokens will stream momentarily…
                </p>
              ) : aiReport ? (
                <MarkdownReport content={aiReport} />
              ) : null}
            </div>
          </Panel>
        ) : (
          <Panel>
            <EmptyState
              icon={RiSparklingLine}
              title="Generate AI Executive Report"
              description={
                scan.scan_mode === "rules_only"
                  ? "This scan ran in Rules-only mode. Run AI enrichment on these findings anytime."
                  : "Synthesize prioritized risk analysis, exploit chains, and remediation steps across all findings."
              }
              action={
                canGenerateAi ? (
                  <Button
                    type="button"
                    variant="primary"
                    leadingIcon={RiSparklingLine}
                    loading={isAiStreaming}
                    onClick={() => void generateAiSummary()}
                  >
                    Generate AI Summary
                  </Button>
                ) : undefined
              }
            />
          </Panel>
        )
      ) : activeTab === "compliance" ? (
        complianceLoading ? (
          <PageLoader label="Evaluating OWASP Top 10, SOC 2 Type II & ISO 27001 controls…" />
        ) : complianceError || !compliance ? (
          <AlertBanner tone="info" title="Compliance scorecard unavailable">
            {complianceError || "Run a completed scan on this workspace to compute framework compliance."}
          </AlertBanner>
        ) : (
          <div className="flex flex-col gap-4">
            <Panel calibrated className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="m-0 text-[16px] font-bold text-[var(--text-primary)]">
                  Overall Readiness: {compliance.overall_readiness_score}% · {compliance.overall_verdict}
                </h2>
                <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-muted)]">
                  Overdue SLA: {compliance.total_overdue_sla} · Pending Suppressions:{" "}
                  {compliance.pending_suppressions_count} · SBOM Verified: {compliance.sbom_verified ? "Yes" : "No"}
                </p>
              </div>
              <a
                href={`/workspace/projects/${scan.project_id}/scans/${scan.id}/compliance/export`}
                target="_blank"
                rel="noreferrer"
                className="ss-btn ss-btn--primary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
              >
                <RiDownloadLine className="size-3.5" aria-hidden="true" />
                Audit Certificate (.html)
              </a>
            </Panel>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <ComplianceScoreCard framework={compliance.frameworks.owasp_top_10} />
              <ComplianceScoreCard framework={compliance.frameworks.soc2} />
              <ComplianceScoreCard framework={compliance.frameworks.iso27001} />
            </div>

            {(
              [
                compliance.frameworks.owasp_top_10,
                compliance.frameworks.soc2,
                compliance.frameworks.iso27001,
              ] as const
            ).map((fw) => (
              <DataTableCard
                key={fw.name}
                kicker="Framework Controls"
                title={fw.name}
                controls={
                  <Badge tone={fw.verdict.toLowerCase().includes("pass") ? "success" : "high"}>
                    {fw.verdict}
                  </Badge>
                }
              >
                <table className="v-table">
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
                        <td className="font-mono text-[12px] font-semibold text-[var(--text-primary)]">
                          {ctrl.control_id}
                        </td>
                        <td>
                          <strong className="text-[13px] text-[var(--text-primary)]">{ctrl.title}</strong>
                          <div className="text-[12px] text-[var(--text-muted)]">{ctrl.description}</div>
                        </td>
                        <td>
                          <Badge
                            size="sm"
                            tone={ctrl.status === "pass" ? "success" : ctrl.status === "warn" ? "medium" : "critical"}
                          >
                            {ctrl.status.toUpperCase()}
                          </Badge>
                        </td>
                        <td className="text-right font-mono tabular-nums">{ctrl.finding_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </DataTableCard>
            ))}
          </div>
        )
      ) : activeTab === "sbom" ? (
        <ScanSbomTab projectId={scan.project_id} scanId={scan.id} />
      ) : loading ? (
        <PageLoader label="Loading findings…" />
      ) : (
        <div className="flex flex-col gap-4">
          {(scan.raw_findings_count && scan.raw_findings_count > (scan.correlated_findings_count ?? findings.length)) ||
          kevCount > 0 ? (
            <DeduplicationCalloutBanner
              rawCount={scan.raw_findings_count || findings.length}
              correlatedCount={scan.correlated_findings_count || findings.length}
              kevCount={kevCount}
            />
          ) : null}

          {sorted.length > 0 ? (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
              <div className="xl:col-span-7">
                <ChartFrame
                  calibrated
                  title={
                    distributionMode === "flow"
                      ? "Triage Severity Funnel"
                      : distributionMode === "layers"
                        ? "Security Layer Coverage"
                        : "Severity Breakdown"
                  }
                  subtitle="Click any severity stage or slice to filter the findings table."
                  headline={findings.length}
                  delta={critHighCount > 0 ? `${critHighCount} high+` : "Low exposure"}
                  deltaTone={critHighCount > 0 ? "critical" : "success"}
                  controls={
                    <div className="flex flex-wrap items-center gap-2">
                      {severityFilter !== "all" ? (
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          onClick={() => setSeverityFilter("all")}
                        >
                          Clear
                        </Button>
                      ) : null}
                      <SegmentedSwitch
                        ariaLabel="Distribution breakdown view"
                        value={distributionMode}
                        onChange={setDistributionMode}
                        items={[
                          { id: "flow", label: "Funnel" },
                          { id: "severity", label: "Donut" },
                          { id: "layers", label: "Layers" },
                        ]}
                      />
                    </div>
                  }
                  footer={
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="flex min-w-0 items-center gap-2 text-[12.5px] text-[var(--text-secondary)]">
                        <RiSparklingLine className="size-4 shrink-0 text-[var(--text-accent)]" aria-hidden="true" />
                        <span className="truncate">
                          {aiReport
                            ? aiPreview || "AI executive summary ready."
                            : "Run AI executive analysis for attack chains and patch summaries."}
                        </span>
                      </span>
                      {aiReport || isAiStreaming ? (
                        <Button
                          type="button"
                          variant="secondary"
                          size="xs"
                          trailingIcon={RiArrowRightSLine}
                          onClick={() => setActiveTab("ai")}
                        >
                          Open AI Summary
                        </Button>
                      ) : canGenerateAi ? (
                        <Button
                          type="button"
                          variant="primary"
                          size="xs"
                          leadingIcon={RiSparklingLine}
                          onClick={() => void generateAiSummary()}
                        >
                          Generate AI
                        </Button>
                      ) : null}
                    </div>
                  }
                >
                  {distributionMode === "flow" ? (
                    <PipelineFunnelChart
                      stages={funnelStages}
                      onStageClick={(sevKey) =>
                        setSeverityFilter((prev) => (prev === sevKey ? "all" : sevKey))
                      }
                    />
                  ) : (
                    <DonutDistributionChart
                      segments={ringSegments}
                      headline={findings.length}
                      centerLabel={distributionMode === "layers" ? "Findings" : "Total"}
                      onSegmentClick={(key) => {
                        if (distributionMode === "layers") {
                          setSearchQuery((prev) => (prev.trim().toLowerCase() === key.toLowerCase() ? "" : key));
                        } else {
                          setSeverityFilter((prev) => (prev === key ? "all" : key));
                        }
                      }}
                    />
                  )}
                </ChartFrame>
              </div>

              <div className="xl:col-span-5">
                <Panel calibrated className="h-full">
                  <RiskMatrixChart findings={sorted} selectedCell={matrixCell} onSelectCell={setMatrixCell} />
                </Panel>
              </div>
            </div>
          ) : null}

          <DataTableCard
            kicker="Findings"
            title={`${filteredAndSortedFindings.length} detected issues`}
            className="overflow-hidden"
          >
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
              <div className="p-4">
                <EmptyState
                  icon={RiShieldCheckLine}
                  title={
                    findings.length > 0
                      ? "No findings match active filters"
                      : scan.status === "cancelled"
                        ? "Scan cancelled"
                        : scan.status === "failed"
                          ? "Scan did not complete"
                          : "No vulnerabilities detected"
                  }
                  description={
                    findings.length > 0
                      ? "Adjust search keywords, matrix selection, or severity filters."
                      : scan.status === "cancelled"
                        ? "The scan was stopped before all security analyzers completed."
                        : scan.status === "failed"
                          ? scan.error_message || "An analyzer error interrupted the scan before results were finalized."
                          : "All active security analyzers passed with zero findings."
                  }
                  action={
                    hasActiveFilters ? (
                      <Button type="button" variant="secondary" size="sm" onClick={resetAllFilters}>
                        Reset filters
                      </Button>
                    ) : undefined
                  }
                />
              </div>
            ) : groupBy !== "none" ? (
              <div className="divide-y divide-[var(--border-subtle)]">
                {groupedFindings.map((group) => {
                  const collapsed = Boolean(collapsedGroups[group.key]);
                  return (
                    <div key={group.key}>
                      <button
                        type="button"
                        onClick={() =>
                          setCollapsedGroups((prev) => ({ ...prev, [group.key]: !prev[group.key] }))
                        }
                        className="flex w-full cursor-pointer items-center justify-between bg-[var(--bg-subtle)]/70 px-4 py-2.5 text-left hover:bg-[var(--bg-subtle)]"
                      >
                        <span className="flex items-center gap-2">
                          <RiArrowRightSLine
                            className={cx("size-4 transition-transform", !collapsed && "rotate-90")}
                            aria-hidden="true"
                          />
                          <strong className="text-[13px] text-[var(--text-primary)] capitalize">
                            {group.label}
                          </strong>
                          <Counter>{group.items.length}</Counter>
                        </span>
                      </button>
                      {!collapsed ? (
                        <FindingsTableRows rows={group.items} onSelect={openFindingDrawer} />
                      ) : null}
                    </div>
                  );
                })}
              </div>
            ) : (
              <FindingsTableRows rows={filteredAndSortedFindings} onSelect={openFindingDrawer} />
            )}
          </DataTableCard>
        </div>
      )}
        </>
      )}

      {/* Slide-Over Finding Detail & Remediation Drawer */}
      <SlideDrawer
        open={Boolean(selected)}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        title={selected ? sanitizeFindingText(selected.title) : "Finding detail"}
        subtitle={
          selected
            ? `${detectionCategoryLabel(selected.engine, selected.vuln_family)} · ${selected.vuln_family}`
            : undefined
        }
      >
        {selected ? (
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selected.severity} />
                <Badge tone="ai" mono>
                  Risk {selected.risk_score.toFixed(1)}
                </Badge>
                <Badge tone={statusBadgeTone(selected.status)} className="capitalize">
                  {selected.status.replace(/_/g, " ")}
                </Badge>
              </div>

              <div className="flex items-center gap-2">
                <SelectField
                  aria-label="Finding status"
                  value={selected.status}
                  disabled={statusBusy}
                  className="h-8 text-[12.5px]"
                  onChange={(e) => void handleStatusChange(selected.id, e.target.value)}
                >
                  <option value="open">Open</option>
                  <option value="triage">In Triage</option>
                  <option value="fixed">Fixed</option>
                  <option value="false_positive">False Positive</option>
                </SelectField>
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  onClick={() => setSuppressOpen((v) => !v)}
                >
                  {suppressOpen ? "Hide suppress" : "Suppress / Risk accept"}
                </Button>
              </div>
            </div>

            <Phase6AFindingBadges finding={toPhase6AFinding(selected, scan.project_id)} />

            {workflowError ? <AlertBanner tone="error">{workflowError}</AlertBanner> : null}

            {suppressOpen ? (
              <Panel className="bg-[var(--bg-subtle)]/55">
                <h3 className="m-0 mb-2 text-[13.5px] font-semibold text-[var(--text-primary)]">
                  Suppression / Exception Justification
                </h3>
                <div className="flex flex-col gap-3">
                  <SelectField
                    label="Classification"
                    value={suppressType}
                    onChange={(e) => setSuppressType(e.target.value as typeof suppressType)}
                  >
                    <option value="false_positive">False Positive</option>
                    <option value="risk_accepted">Risk Accepted (time-bounded)</option>
                    <option value="compensating_control">Compensating Control Present</option>
                  </SelectField>
                  <TextArea
                    label="Justification"
                    value={suppressJustification}
                    onChange={(e) => setSuppressJustification(e.target.value)}
                    placeholder="Document mitigating control or why this finding does not apply…"
                  />
                  <label className="flex cursor-pointer items-center gap-2 text-[12.5px] text-[var(--text-secondary)]">
                    <input
                      type="checkbox"
                      checked={requestApproval}
                      onChange={(e) => setRequestApproval(e.target.checked)}
                    />
                    <span>Route through 2-person approval queue</span>
                  </label>
                  <div className="flex justify-end gap-2">
                    <Button type="button" variant="secondary" size="xs" onClick={() => setSuppressOpen(false)}>
                      Cancel
                    </Button>
                    <Button
                      type="button"
                      variant="primary"
                      size="xs"
                      loading={suppressBusy}
                      onClick={() => void handleSubmitSuppression()}
                    >
                      Submit suppression
                    </Button>
                  </div>
                </div>
              </Panel>
            ) : null}

            {/* Metadata Box */}
            <div className="grid grid-cols-1 gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 p-3.5 sm:grid-cols-2">
              <div>
                <span className="block text-[11px] font-bold tracking-wider text-[var(--text-muted)] uppercase">
                  Analysis layer
                </span>
                <span className="text-[13px] font-medium text-[var(--text-primary)]">
                  {detectionCategoryLabel(selected.engine, selected.vuln_family)}
                </span>
              </div>
              <div>
                <span className="block text-[11px] font-bold tracking-wider text-[var(--text-muted)] uppercase">
                  Rule &amp; taxonomy
                </span>
                <span className="font-mono text-[12px] text-[var(--text-primary)] break-all">
                  {sanitizeRuleId(selected.rule_id) || "Standard security check"}
                  {selected.cve_id ? ` · ${selected.cve_id}` : ""}
                </span>
              </div>
              {selected.file_path ? (
                <div className="sm:col-span-2">
                  <span className="block text-[11px] font-bold tracking-wider text-[var(--text-muted)] uppercase">
                    Source location
                  </span>
                  {blobHref ? (
                    <a
                      href={blobHref}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 font-mono text-[12.5px] font-semibold text-[var(--text-accent)] no-underline hover:underline break-all"
                    >
                      <span>
                        {selected.file_path}
                        {selected.line_start ? `:${selected.line_start}` : ""}
                      </span>
                      <RiExternalLinkLine className="size-3.5 shrink-0" aria-hidden="true" />
                    </a>
                  ) : (
                    <code className="font-mono text-[12.5px] text-[var(--text-primary)] break-all">
                      {selected.file_path}
                      {selected.line_start ? `:${selected.line_start}` : ""}
                    </code>
                  )}
                </div>
              ) : null}
            </div>

            {selected.message ? (
              <div>
                <span className="mb-1.5 block text-[11px] font-bold tracking-wider text-[var(--text-muted)] uppercase">
                  Summary &amp; context
                </span>
                <p className="m-0 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/35 p-3.5 text-[13px] leading-relaxed text-[var(--text-primary)]">
                  {sanitizeFindingText(selected.message)}
                </p>
              </div>
            ) : null}

            {selected.snippet ? (
              <CodeViewer
                code={selected.snippet}
                title={selected.line_start ? `Code context · Line ${selected.line_start}` : "Code context"}
              />
            ) : null}

            {selected.ai_verdict ? (
              <AlertBanner tone="info" title={`AI Verdict: ${selected.ai_verdict}`}>
                {selected.ai_rationale ? sanitizeFindingText(selected.ai_rationale) : "Prioritized triage available."}
              </AlertBanner>
            ) : null}

            {/* Remediation Patch / PR */}
            <div className="flex flex-col gap-3 border-t border-[var(--border-subtle)] pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="m-0 text-[14px] font-semibold text-[var(--text-primary)]">
                    Remediation Patch &amp; Pull Request
                  </h3>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    Generate verified unified diffs or interactive TODO prompts, then open a GitHub PR.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    leadingIcon={RiCodeSSlashLine}
                    loading={fixPlanBusy}
                    disabled={prBusy}
                    onClick={() => void handleGenerateFixPlan(selected.id)}
                  >
                    {fixPlan ? "Re-analyze Fix" : "Analyze & Preview Fix"}
                  </Button>
                  <Button
                    type="button"
                    variant={fixPlan?.remediation_kind === "guided_todo" ? "secondary" : "primary"}
                    size="sm"
                    leadingIcon={RiGitPullRequestLine}
                    loading={prBusy}
                    disabled={fixPlanBusy || !githubRepoFullName}
                    onClick={() => void handleOpenPullRequest(selected.id)}
                  >
                    {selected.remediation_pr_url
                      ? "Refresh PR"
                      : fixPlan?.remediation_kind === "guided_todo"
                        ? "Open Spec PR (.md)"
                        : "Open Pull Request"}
                  </Button>
                </div>
              </div>

              {githubRepoFullName ? (
                <GitHubBotInstallPrompt
                  projectId={scan.project_id}
                  repoFullName={githubRepoFullName}
                  variant="inline"
                />
              ) : (
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  Attach a GitHub repository on this project to enable 1-click remediation Pull Requests.
                </p>
              )}

              {fixPlanError ? <AlertBanner tone="error">{fixPlanError}</AlertBanner> : null}
              {prError ? <AlertBanner tone="error">{prError}</AlertBanner> : null}

              {selected.remediation_pr_url ? (
                <AlertBanner
                  tone="success"
                  title="GitHub Pull Request Linked"
                  action={
                    <a
                      href={selected.remediation_pr_url}
                      target="_blank"
                      rel="noreferrer"
                      className="ss-btn ss-btn--secondary ss-btn--xs inline-flex items-center gap-1 no-underline"
                    >
                      <span>View PR</span>
                      <RiExternalLinkLine className="size-3.5" aria-hidden="true" />
                    </a>
                  }
                >
                  {(selected.remediation_branch || prResult?.branch_name) && (
                    <span className="font-mono text-[12px]">
                      Branch: {selected.remediation_branch || prResult?.branch_name}
                    </span>
                  )}
                </AlertBanner>
              ) : null}

              {fixPlan ? (
                <div className="flex flex-col gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/45 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className="text-[13px] text-[var(--text-primary)]">{fixPlan.pr_title}</strong>
                      <Badge
                        size="sm"
                        tone={
                          fixPlan.remediation_kind === "guided_todo"
                            ? "high"
                            : fixPlan.confidence === "high"
                              ? "success"
                              : "medium"
                        }
                      >
                        {fixPlan.remediation_kind === "guided_todo"
                          ? `Guided TODO${fixPlan.confidence_score != null ? ` · ${fixPlan.confidence_score}%` : ""}`
                          : `${fixPlan.confidence} confidence${fixPlan.confidence_score != null ? ` · ${fixPlan.confidence_score}%` : ""}`}
                      </Badge>
                      {fixPlan.diff_verified ? (
                        <Badge size="sm" tone="low">Dry-run verified</Badge>
                      ) : null}
                    </div>
                    {fixPlan.ai_fix_prompt ? (
                      <CopyButton value={fixPlan.ai_fix_prompt} label="Copy AI Prompt" size="sm" />
                    ) : null}
                  </div>

                  {fixPlan.confidence_reason ? (
                    <p className="m-0 text-[12px] text-[var(--text-muted)]">{fixPlan.confidence_reason}</p>
                  ) : null}

                  {fixPlan.remediation_kind === "guided_todo" ? (
                    <div className="flex flex-col gap-3">
                      {fixPlan.todo_steps && fixPlan.todo_steps.length > 0 ? (
                        <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
                          {fixPlan.todo_steps.map((step, idx) => {
                            const checked = Boolean(todoChecked[idx]);
                            return (
                              <li key={`${idx}-${step.slice(0, 20)}`}>
                                <label className="flex cursor-pointer items-start gap-2 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-[12.5px]">
                                  <input
                                    type="checkbox"
                                    className="mt-0.5 shrink-0"
                                    checked={checked}
                                    onChange={() =>
                                      setTodoChecked((prev) => ({ ...prev, [idx]: !prev[idx] }))
                                    }
                                  />
                                  <span className={checked ? "text-[var(--text-muted)] line-through" : "text-[var(--text-primary)]"}>
                                    {step}
                                  </span>
                                </label>
                              </li>
                            );
                          })}
                        </ul>
                      ) : null}

                      {fixPlan.ai_fix_prompt ? (
                        <CodeViewer
                          code={fixPlan.ai_fix_prompt}
                          title="Prompt for Cursor / Claude Code / Copilot"
                        />
                      ) : null}
                    </div>
                  ) : (
                    <UnifiedDiffViewer diff={fixPlan.unified_diff} fileName={fixPlan.target_file} />
                  )}
                </div>
              ) : null}
            </div>
          </div>
        ) : null}
      </SlideDrawer>

      {/* Share Report Modal */}
      <Modal
        open={shareOpen}
        onOpenChange={setShareOpen}
        title="Share Read-Only Scan Report"
        subtitle="Anyone with this signed token URL can view findings without logging in."
        size="sm"
        footer={
          <>
            {shareUrl ? (
              <ConfirmButton
                variant="danger"
                size="sm"
                confirmLabel="Confirm revoke"
                loading={shareBusy}
                onConfirm={() => void revokeShare()}
              >
                Revoke link
              </ConfirmButton>
            ) : null}
            <Button type="button" variant="secondary" size="sm" onClick={() => setShareOpen(false)}>
              Done
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          {shareBusy && !shareUrl ? (
            <div className="flex items-center gap-2 py-1 text-[13px] text-[var(--text-muted)]">
              <Spinner size="sm" /> Generating read-only share link…
            </div>
          ) : null}
          {shareError ? <AlertBanner tone="error">{shareError}</AlertBanner> : null}
          {shareUrl ? (
            <div className="flex flex-col gap-2">
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  readOnly
                  value={shareUrl}
                  aria-label="Share link"
                  onFocus={(e) => e.currentTarget.select()}
                  className="h-9 min-w-0 flex-1 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-canvas)] px-2.5 font-mono text-[12px] text-[var(--text-primary)] outline-none"
                />
                <CopyButton value={shareUrl} label="Copy URL" size="sm" />
              </div>
              <p className="m-0 text-[12px] text-[var(--text-muted)]">
                Anyone with this signed token link can inspect findings in read-only mode.
              </p>
            </div>
          ) : !shareBusy && !shareError ? (
            <div className="flex items-center justify-between gap-3 py-1">
              <span className="text-[13px] text-[var(--text-secondary)]">
                Create a signed public URL for this scan report.
              </span>
              <Button type="button" variant="primary" size="sm" onClick={() => void openShare(true)}>
                Generate link
              </Button>
            </div>
          ) : null}
        </div>
      </Modal>
    </div>
  );

  if (variant === "page") {
    return (
      <main className="flex w-full flex-1 flex-col px-4 py-5 sm:px-6 lg:px-7">
        {reportBody}
      </main>
    );
  }

  return (
    <Modal
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={resolvedProjectName}
      size="xl"
    >
      {reportBody}
    </Modal>
  );
}

function FindingsTableRows({
  rows,
  onSelect,
}: {
  rows: Finding[];
  onSelect: (f: Finding) => void;
}) {
  return (
    <table className="v-table">
      <thead>
        <tr>
          <th>Severity</th>
          <th>Finding</th>
          <th className="hidden md:table-cell">Layer / Location</th>
          <th className="hidden sm:table-cell">Risk</th>
          <th>Status</th>
          <th className="text-right">Inspect</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((f) => (
          <tr
            key={f.id}
            onClick={() => onSelect(f)}
            className="cursor-pointer transition-colors hover:bg-[var(--bg-subtle)]/65"
          >
            <td>
              <SeverityBadge severity={f.severity} />
            </td>
            <td>
              <div className="flex min-w-0 flex-col gap-1">
                <span className="max-w-[440px] truncate text-[13.5px] font-semibold text-[var(--text-primary)]">
                  {sanitizeFindingText(f.title)}
                </span>
                <Phase6AFindingBadges finding={toPhase6AFinding(f, "")} />
              </div>
            </td>
            <td className="hidden md:table-cell">
              <div className="flex min-w-0 flex-col gap-0.5">
                <span className="text-[12px] font-medium text-[var(--text-secondary)]">
                  {detectionCategoryLabel(f.engine, f.vuln_family)}
                </span>
                {f.file_path ? (
                  <code className="max-w-[260px] truncate font-mono text-[11.5px] text-[var(--text-muted)]">
                    {f.file_path}{f.line_start ? `:${f.line_start}` : ""}
                  </code>
                ) : null}
              </div>
            </td>
            <td className="hidden sm:table-cell font-mono text-[12.5px] font-semibold text-[var(--text-primary)] tabular-nums">
              {f.risk_score.toFixed(1)}
            </td>
            <td>
              <StatusDot
                tone={
                  f.status === "fixed"
                    ? "green"
                    : f.status === "triage"
                      ? "yellow"
                      : f.status === "false_positive"
                        ? "neutral"
                        : "rose"
                }
                label={f.status.replace(/_/g, " ")}
                className="capitalize"
              />
            </td>
            <td className="text-right">
              <span className="inline-flex items-center gap-0.5 text-[12.5px] font-semibold text-[var(--text-accent)]">
                Details
                <RiArrowRightSLine className="size-4" aria-hidden="true" />
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
