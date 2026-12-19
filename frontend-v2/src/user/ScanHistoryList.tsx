import { Link, useNavigate } from "react-router-dom";
import { RiArrowRightSLine, RiGitCommitLine, RiRadarLine } from "@remixicon/react";
import {
  Button,
  ConfirmButton,
  CopyButton,
  DataTableCard,
  EmptyState,
  Spinner,
  StatusDot,
} from "@/design-system";
import { formatStatus } from "@/lib/avatars";
import {
  findingsCountLabel,
  formatScanDuration,
  relativeTime,
  scanHeadline,
  scanTriggerLabel,
  shortCommit,
} from "@/lib/scanDisplay";
import { formatLocalDateTime } from "@/lib/time";
import type { Scan } from "@/lib/workspace";
import { cx } from "@/utils/cx";

type Props = {
  scans: Scan[];
  projectId?: string;
  title?: string;
  emptyTitle?: string;
  emptyBody?: string;
  showProjectName?: boolean;
  enteringIds?: string[];
  onCancel?: (scanId: string) => void;
};

function scanStatusTone(status: string): "green" | "yellow" | "blue" | "rose" | "neutral" {
  const s = (status || "").toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "blue";
}

function findingsTextTone(scan: Scan): string {
  const bySev = scan.summary?.by_severity;
  if (scan.summary?.policy_failed || (bySev?.critical ?? 0) > 0) return "text-[var(--sev-crit-ink)]";
  if ((bySev?.high ?? 0) > 0) return "text-[var(--sev-high-ink)]";
  return "text-[var(--text-primary)]";
}

export function ScanHistoryList({
  scans,
  projectId,
  title = "Recent scans",
  emptyTitle = "No scans yet",
  emptyBody = "Launch a scan to analyze secrets, vulnerable dependencies, and static code flaws.",
  showProjectName = false,
  enteringIds = [],
  onCancel,
}: Props) {
  const navigate = useNavigate();

  return (
    <DataTableCard
      kicker={title}
      title={`${scans.length} ${scans.length === 1 ? "run" : "runs"}`}
    >
      {!scans.length ? (
        <div className="p-4">
          <EmptyState icon={RiRadarLine} title={emptyTitle} description={emptyBody} />
        </div>
      ) : (
        <table className="v-table">
          <thead>
            <tr>
              <th>Scan / Commit</th>
              {showProjectName ? <th className="hidden md:table-cell">Project</th> : null}
              <th>Status</th>
              <th className="hidden sm:table-cell">Trigger</th>
              <th>Findings</th>
              <th className="hidden lg:table-cell">Duration</th>
              <th className="text-right">Report</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((scan) => {
              const pid = projectId || scan.project_id;
              const href = pid ? `/user/projects/${pid}/scans/${scan.id}` : "";
              const sha = shortCommit(scan.commit_short, scan.commit_sha);
              const when = relativeTime(scan.finished_at || scan.created_at);
              const exactTime = formatLocalDateTime(scan.finished_at || scan.created_at);
              const scanning = scan.status === "queued" || scan.status === "running";
              const findingsLabel = findingsCountLabel(scan);
              const headline = scanHeadline(scan);
              const entering = enteringIds.includes(scan.id);
              const percent = Math.max(
                4,
                Math.min(100, Number(scan.progress?.percent ?? (scan.status === "running" ? 18 : 6))),
              );

              return (
                <tr
                  key={scan.id}
                  onClick={href ? () => navigate(href) : undefined}
                  onKeyDown={
                    href
                      ? (e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            navigate(href);
                          }
                        }
                      : undefined
                  }
                  tabIndex={href ? 0 : undefined}
                  className={cx(
                    "group",
                    href && "cursor-pointer focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)]",
                    entering && "v-enter",
                  )}
                >
                  <td>
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span className="flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                        {scanning ? <Spinner size="sm" /> : <RiRadarLine className="size-4" aria-hidden="true" />}
                      </span>
                      <div className="min-w-0 flex-1">
                        <span className="block max-w-[440px] truncate text-[13px] font-semibold text-[var(--text-primary)]">
                          {headline}
                        </span>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11.5px] text-[var(--text-muted)]">
                          {showProjectName && scan.project_name ? (
                            <span className="font-semibold text-[var(--text-secondary)] md:hidden">
                              {scan.project_name}
                            </span>
                          ) : null}
                          {sha ? (
                            <span
                              className="inline-flex items-center gap-1"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <span className="inline-flex items-center gap-1 font-mono text-[11.5px] text-[var(--text-secondary)]">
                                <RiGitCommitLine className="size-3 text-[var(--text-muted)]" aria-hidden="true" />
                                {sha}
                              </span>
                              <CopyButton value={scan.commit_sha || sha} label="SHA" size="xs" />
                            </span>
                          ) : null}
                          <span title={exactTime}>{when ? `Scanned ${when}` : exactTime}</span>
                          {scanning ? (
                            <span className="font-mono font-bold text-[var(--text-accent)]">· {percent}%</span>
                          ) : null}
                        </div>
                      </div>
                    </div>
                  </td>

                  {showProjectName ? (
                    <td className="hidden md:table-cell" onClick={(e) => e.stopPropagation()}>
                      {scan.project_name && pid ? (
                        <Link
                          to={`/user/projects/${pid}`}
                          className="font-semibold text-[var(--text-accent)] no-underline hover:underline"
                        >
                          {scan.project_name}
                        </Link>
                      ) : (
                        <span className="text-[var(--text-muted)]">{scan.project_name || "—"}</span>
                      )}
                    </td>
                  ) : null}

                  <td>
                    <StatusDot
                      tone={scanStatusTone(scan.status)}
                      pulse={scanning}
                      label={formatStatus(scan.status).toLowerCase()}
                    />
                  </td>

                  <td className="hidden sm:table-cell text-[12.5px] text-[var(--text-secondary)]">
                    {scanTriggerLabel(scan)}
                  </td>

                  <td>
                    {scanning ? (
                      <span className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-accent)]">
                        <Spinner size="xs" />
                        running
                      </span>
                    ) : findingsLabel === "—" || findingsLabel === "…" ? (
                      <span className="text-[var(--text-muted)]">{findingsLabel}</span>
                    ) : findingsLabel === "0" ? (
                      <span className="font-mono text-[12.5px] font-medium text-[var(--status-ok-ink)] tabular-nums">
                        0 findings
                      </span>
                    ) : (
                      <span className={cx("font-mono text-[12.5px] font-semibold tabular-nums", findingsTextTone(scan))}>
                        {findingsLabel} {findingsLabel === "1" ? "finding" : "findings"}
                      </span>
                    )}
                  </td>

                  <td className="hidden lg:table-cell font-mono text-[12px] text-[var(--text-secondary)] tabular-nums">
                    {formatScanDuration(scan)}
                  </td>

                  <td className="text-right" onClick={(e) => e.stopPropagation()}>
                    {scanning && onCancel ? (
                      <ConfirmButton
                        label={scan.cancel_requested ? "Cancelling…" : "Cancel"}
                        confirmLabel="Confirm Stop"
                        size="xs"
                        disabled={Boolean(scan.cancel_requested)}
                        onConfirm={() => onCancel(scan.id)}
                      />
                    ) : href ? (
                      <Button
                        variant="secondary"
                        size="xs"
                        trailingIcon={RiArrowRightSLine}
                        onClick={() => navigate(href)}
                      >
                        Report
                      </Button>
                    ) : null}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </DataTableCard>
  );
}
