import { useEffect, useMemo, useState } from "react";
import {
  RiCheckLine,
  RiCloseLine,
  RiSubtractLine,
  RiTerminalLine,
} from "@remixicon/react";
import { LottieLoader, Panel, SeverityBadge } from "@/design-system";
import { sanitizeFindingText, sanitizeProgressLog } from "@/lib/detectionLabels";
import { formatScanDuration } from "@/lib/scanDisplay";
import { scanProgressLabel } from "@/lib/scanProgress";
import type { Scan, ScanProgressStep } from "@/lib/workspace";
import { cx } from "@/utils/cx";

const DEFAULT_PIPELINE_TEMPLATE: Array<{ id: string; short: string; label: string }> = [
  { id: "clone", short: "Sync", label: "Repository Sync" },
  { id: "secrets", short: "Secrets", label: "Secrets & Credentials" },
  { id: "sca", short: "Deps", label: "Dependencies & CVEs" },
  { id: "sast", short: "Code", label: "Static Code Analysis" },
  { id: "iac", short: "IaC / CI", label: "IaC, Containers & CI/CD" },
  { id: "sbom", short: "SBOM", label: "SBOM & Licenses" },
  { id: "dast", short: "DAST", label: "Live Web Probe" },
  { id: "correlate", short: "Intel", label: "Threat Intel & Correlation" },
  { id: "reporting", short: "Report", label: "Report & AI Summary" },
];

function shortLabelFor(id: string, fallback: string): string {
  return DEFAULT_PIPELINE_TEMPLATE.find((s) => s.id === id)?.short || fallback;
}

function buildStepsForScan(scan: Scan): ScanProgressStep[] {
  const existing = scan.progress?.steps;
  if (existing && existing.length > 0) {
    return existing;
  }
  const st = (scan.status || "").toLowerCase();
  const phase = (scan.progress?.phase || "").toLowerCase();
  const isDone = st === "completed" || st === "succeeded";
  const isFailed = st === "failed";
  const isCancelled = st === "cancelled";

  const activeStageId =
    phase === "cloning" || phase === "queued"
      ? "clone"
      : phase.startsWith("secrets")
        ? "secrets"
        : phase.startsWith("sca")
          ? "sca"
          : phase === "semgrep" || phase === "bandit" || phase === "nodejs"
            ? "sast"
            : phase === "iac" || phase === "docker" || phase === "shell" || phase === "cicd" || phase === "kube" || phase === "terraform"
              ? "iac"
              : phase === "dast"
                ? "dast"
                : phase === "correlate"
                  ? "correlate"
                  : phase === "reporting" || isDone
                    ? "reporting"
                    : "clone";

  const activeIdx = Math.max(
    0,
    DEFAULT_PIPELINE_TEMPLATE.findIndex((s) => s.id === activeStageId),
  );

  return DEFAULT_PIPELINE_TEMPLATE.map((tmpl, idx) => {
    let status: ScanProgressStep["status"] = "pending";
    if (isDone) {
      status = "completed";
    } else if (isFailed || isCancelled) {
      status = idx < activeIdx ? "completed" : idx === activeIdx ? "failed" : "pending";
    } else if (st === "queued") {
      status = idx === 0 ? "running" : "pending";
    } else if (idx < activeIdx) {
      status = "completed";
    } else if (idx === activeIdx) {
      status = "running";
    }
    return {
      id: tmpl.id,
      label: tmpl.label,
      status,
      findings_count: 0,
      by_severity: {},
      recent_findings: [],
      detail: status === "running" ? scanProgressLabel(scan.progress, scan.status) : "",
    };
  });
}

function severitySummaryText(bySev?: Record<string, number>): string {
  if (!bySev) return "";
  const parts: string[] = [];
  for (const [k, label] of [
    ["critical", "Critical"],
    ["high", "High"],
    ["medium", "Medium"],
    ["low", "Low"],
    ["info", "Info"],
  ] as const) {
    const n = Number(bySev[k] || 0);
    if (n > 0) parts.push(`${n} ${label}`);
  }
  return parts.join(" · ");
}

export function ScanTimelineBar({
  scan,
  closingSoon = false,
  className,
}: {
  scan: Scan;
  closingSoon?: boolean;
  className?: string;
}) {
  const steps = useMemo(() => buildStepsForScan(scan), [scan]);
  const scanning = scan.status === "queued" || scan.status === "running";
  const progressPct = Math.max(0, Math.min(100, Number(scan.progress?.percent ?? (scanning ? 4 : 100))));
  const progressLabel = scanProgressLabel(scan.progress, scan.status);
  const liveLogs = scan.progress?.logs || [];
  const findingsSoFar = scan.progress?.findings_so_far ?? scan.summary?.findings_count ?? 0;
  const etaRemaining = scan.progress?.eta_remaining_seconds ?? scan.eta_seconds;

  const autoStepId = useMemo(() => {
    const running = steps.find((s) => s.status === "running");
    if (running) return running.id;
    const withFindings = [...steps].reverse().find((s) => (s.findings_count ?? 0) > 0);
    if (withFindings) return withFindings.id;
    const lastCompleted = [...steps].reverse().find((s) => s.status === "completed" || s.status === "failed");
    return lastCompleted?.id || steps[0]?.id || "clone";
  }, [steps]);

  const [manualStepId, setManualStepId] = useState<string | null>(null);
  const [logsExpanded, setLogsExpanded] = useState(false);

  useEffect(() => {
    setManualStepId(null);
  }, [scan.id]);

  const selectedId = manualStepId && steps.some((s) => s.id === manualStepId) ? manualStepId : autoStepId;
  const selectedStep = steps.find((s) => s.id === selectedId) || steps[0];

  const completedStepsCount = steps.filter((s) => s.status === "completed" || s.status === "skipped").length;
  const trackPct = scanning
    ? Math.max(progressPct, Math.round((completedStepsCount / Math.max(1, steps.length)) * 100))
    : 100;

  return (
    <Panel calibrated className={cx("flex flex-col gap-5 p-5 sm:p-6", className)}>
      {/* Top Timeline Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex min-w-0 items-center gap-3.5">
          {scanning ? <LottieLoader variant="scan" size="xs" /> : null}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                {progressLabel || (scanning ? "Executing security pipeline…" : "Scan completed")}
              </h2>
              {closingSoon ? (
                <span className="font-mono text-[11.5px] text-[var(--status-ok-ink)]">
                  · hiding shortly
                </span>
              ) : scanning && typeof etaRemaining === "number" && etaRemaining > 0 ? (
                <span className="font-mono text-[11.5px] text-[var(--text-muted)] tabular-nums">
                  ~{etaRemaining}s left
                </span>
              ) : null}
            </div>
            <p className="m-0 mt-1 text-[12px] text-[var(--text-muted)]">
              {completedStepsCount} of {steps.length} stages processed · Elapsed {formatScanDuration(scan)}
            </p>
          </div>
        </div>

        <div className="flex items-baseline gap-4">
          <span
            className={cx(
              "font-mono text-[12.5px] font-semibold tabular-nums",
              findingsSoFar > 0 ? "text-[var(--sev-crit-ink)]" : "text-[var(--status-ok-ink)]",
            )}
          >
            {findingsSoFar} {findingsSoFar === 1 ? "finding" : "findings"} {scanning ? "so far" : "total"}
          </span>
          <span className="font-mono text-[18px] font-bold text-[var(--text-primary)] tabular-nums">
            {progressPct}%
          </span>
        </div>
      </div>

      {/* Horizontal Step-by-Step Timeline Chart */}
      <div className="overflow-x-auto pb-1.5">
        <div className="relative min-w-[820px]">
          {/* Progress connector track behind nodes */}
          <div className="pointer-events-none absolute top-[20px] right-[5.5%] left-[5.5%] h-[2px] bg-[var(--border-subtle)]">
            <div
              className="h-full bg-[var(--accent)] transition-[width] duration-300"
              style={{ width: `${Math.min(100, Math.max(2, trackPct))}%` }}
            />
          </div>

          <div
            className="relative grid gap-2.5"
            style={{ gridTemplateColumns: `repeat(${steps.length}, minmax(0, 1fr))` }}
          >
            {steps.map((step) => {
              const selected = step.id === selectedStep?.id;
              const count = Number(step.findings_count || 0);
              const running = step.status === "running";
              const completed = step.status === "completed";
              const failed = step.status === "failed";
              const skipped = step.status === "skipped";

              return (
                <button
                  key={step.id}
                  type="button"
                  onClick={() => setManualStepId(step.id)}
                  className={cx(
                    "group flex cursor-pointer flex-col items-center gap-2 rounded-[7px] border px-2 py-2.5 text-center transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                    selected
                      ? "border-[var(--border-control)] bg-[var(--bg-subtle)]"
                      : "border-transparent bg-transparent hover:bg-[var(--bg-subtle)]/55",
                  )}
                >
                  <span
                    className={cx(
                      "relative z-10 flex size-8 items-center justify-center rounded-full border text-[11px] font-bold transition-colors",
                      completed
                        ? "border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-ink)]"
                        : running
                          ? "v-live-ring border-[var(--accent)] bg-[var(--bg-surface)] text-[var(--accent)]"
                          : failed
                            ? "border-[var(--sev-crit-border)] bg-[var(--sev-crit-bg)] text-[var(--sev-crit-ink)]"
                            : skipped
                              ? "border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)]"
                              : "border-[var(--border-control)] bg-[var(--bg-surface)] text-[var(--text-muted)]",
                    )}
                  >
                    {completed ? (
                      <RiCheckLine className="size-3.5" aria-hidden="true" />
                    ) : running ? (
                      <span className="size-2 rounded-full bg-[var(--accent)]" />
                    ) : failed ? (
                      <RiCloseLine className="size-3.5" aria-hidden="true" />
                    ) : skipped ? (
                      <RiSubtractLine className="size-3" aria-hidden="true" />
                    ) : (
                      <span className="size-1.5 rounded-full bg-[var(--text-muted)]/55" />
                    )}
                  </span>

                  <span
                    className={cx(
                      "max-w-full truncate text-[11.5px] font-semibold",
                      selected || running || completed ? "text-[var(--text-primary)]" : "text-[var(--text-muted)]",
                    )}
                  >
                    {shortLabelFor(step.id, step.label)}
                  </span>

                  <span
                    className={cx(
                      "font-mono text-[10.5px] font-medium tabular-nums",
                      count > 0
                        ? "text-[var(--sev-crit-ink)] font-semibold"
                        : completed
                          ? "text-[var(--status-ok-ink)]"
                          : running
                            ? "text-[var(--accent)]"
                            : "text-[var(--text-muted)]",
                    )}
                  >
                    {count > 0
                      ? `${count} found`
                      : completed
                        ? "clean"
                        : running
                          ? "active"
                          : skipped
                            ? "skipped"
                            : "pending"}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Selected Step Live Details & Findings Preview */}
      {selectedStep ? (
        <div className="rounded-[7px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 sm:p-4.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">{selectedStep.label}</span>
              <span className="text-[12px] text-[var(--text-muted)]">·</span>
              <span className="text-[12px] capitalize text-[var(--text-secondary)]">
                {selectedStep.detail ? sanitizeFindingText(selectedStep.detail) : selectedStep.status}
              </span>
            </div>
            <div className="flex items-center gap-3">
              {severitySummaryText(selectedStep.by_severity) ? (
                <span className="font-mono text-[11.5px] font-medium text-[var(--text-muted)] tabular-nums">
                  {severitySummaryText(selectedStep.by_severity)}
                </span>
              ) : null}
              <span
                className={cx(
                  "font-mono text-[12px] font-semibold tabular-nums",
                  (selectedStep.findings_count || 0) > 0
                    ? "text-[var(--sev-crit-ink)]"
                    : "text-[var(--text-muted)]",
                )}
              >
                {selectedStep.findings_count || 0} findings
              </span>
            </div>
          </div>

          {selectedStep.recent_findings && selectedStep.recent_findings.length > 0 ? (
            <div className="mt-3 divide-y divide-[var(--border-subtle)] rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
              {selectedStep.recent_findings.map((rf, idx) => (
                <div
                  key={`${selectedStep.id}-f-${idx}`}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12px]"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <SeverityBadge severity={rf.severity} />
                    <span className="truncate font-medium text-[var(--text-primary)]">
                      {sanitizeFindingText(rf.title)}
                    </span>
                  </div>
                  {rf.location ? (
                    <code className="max-w-[260px] truncate font-mono text-[11px] text-[var(--text-muted)]">
                      {rf.location}
                    </code>
                  ) : null}
                </div>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}

      {/* Expandable Live Stream Logs */}
      {liveLogs.length > 0 ? (
        <div className="border-t border-[var(--border-subtle)] pt-2">
          <button
            type="button"
            onClick={() => setLogsExpanded((v) => !v)}
            className="inline-flex cursor-pointer items-center gap-1.5 border-0 bg-transparent p-0 font-mono text-[11.5px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            <RiTerminalLine className="size-3.5" aria-hidden="true" />
            <span>
              {logsExpanded ? "Hide" : "Show"} stream log ({liveLogs.length})
            </span>
          </button>
          {logsExpanded ? (
            <div className="mt-2 max-h-40 overflow-y-auto rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2.5 font-mono text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
              {liveLogs.map((row, i) => (
                <div key={`${row.t || "log"}-${i}`}>{sanitizeProgressLog(row.msg)}</div>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </Panel>
  );
}
