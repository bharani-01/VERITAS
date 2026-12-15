import { Link, useNavigate } from "react-router-dom";
import {
  RiArrowRightSLine,
  RiGitCommitLine,
  RiRadarLine,
} from "@remixicon/react";
import { OrbitLoader } from "../components/OrbitLoader";
import { BuiButton } from "../components/boardui/Button";
import { Chip, StatusDot } from "../components/boardui/Chip";
import { BuiTableCard } from "../components/boardui/MarketingWidgets";
import { formatStatus } from "../lib/avatars";
import {
  findingsCountLabel,
  formatScanDuration,
  relativeTime,
  scanHeadline,
  scanTriggerLabel,
  shortCommit,
} from "../lib/scanDisplay";
import { formatLocalDateTime } from "../lib/time";
import type { Scan } from "../lib/workspace";
import { cx } from "@/utils/cx";

type Props = {
  scans: Scan[];
  /** When set, rows navigate to /user/projects/:id/scans/:scanId */
  projectId?: string;
  title?: string;
  emptyTitle?: string;
  emptyBody?: string;
  showProjectName?: boolean;
  /** Scan ids that just appeared — play enter animation */
  enteringIds?: string[];
  onCancel?: (scanId: string) => void;
};

function scanStatusTone(status: string): "green" | "yellow" | "indigo" | "rose" | "neutral" {
  const s = (status || "").toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  if (s === "cancelled") return "neutral";
  return "indigo";
}

function findingsChipColor(scan: Scan): "rose" | "yellow" | "orange" {
  const bySev = scan.summary?.by_severity;
  if (scan.summary?.policy_failed) return "rose";
  if ((bySev?.critical ?? 0) > 0) return "rose";
  if ((bySev?.high ?? 0) > 0) return "orange";
  return "yellow";
}

/** BoardUI scan history table shared by project workspaces. */
export function ScanHistoryList({
  scans,
  projectId,
  title = "Recent scans",
  emptyTitle = "No scans yet",
  emptyBody = "Start a scan to analyze dependencies, code patterns, and repository secrets.",
  showProjectName = false,
  enteringIds = [],
  onCancel,
}: Props) {
  const navigate = useNavigate();

  return (
    <BuiTableCard
      kicker={title}
      totalLabel={`${scans.length} ${scans.length === 1 ? "run" : "runs"}`}
    >
      {!scans.length ? (
        <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
          <span className="flex size-10 items-center justify-center rounded-xl border border-separator-border bg-background-secondary-default text-text-tertiary">
            <RiRadarLine className="size-5" aria-hidden />
          </span>
          <p className="m-0 text-body-semibold text-text-primary">{emptyTitle}</p>
          <p className="m-0 max-w-md text-body-2-regular text-text-secondary">{emptyBody}</p>
        </div>
      ) : (
        <div className="w-full overflow-x-auto">
          <table className="bui-table">
            <thead>
              <tr>
                <th>Scan / Commit</th>
                {showProjectName && <th className="hidden md:table-cell">Project</th>}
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
                  2,
                  Math.min(100, Number(scan.progress?.percent ?? (scan.status === "running" ? 15 : 4))),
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
                      href &&
                        "cursor-pointer transition-colors hover:bg-background-secondary-default/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-border-focus-ring",
                      entering && "animate-number-fade",
                    )}
                  >
                    <td>
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span
                          className={cx(
                            "flex size-7 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-background-secondary-default",
                            scan.status === "failed"
                              ? "text-text-status-rose"
                              : "text-text-secondary",
                          )}
                        >
                          {scanning ? (
                            <OrbitLoader size="sm" />
                          ) : (
                            <RiRadarLine className="size-3.5" aria-hidden />
                          )}
                        </span>
                        <div className="min-w-0">
                          <span className="block max-w-[440px] truncate text-body-medium text-text-primary">
                            {headline}
                          </span>
                          <span className="mt-0.5 flex flex-wrap items-center gap-1.5 text-caption-1-regular text-text-tertiary">
                            {showProjectName && scan.project_name && (
                              <span className="font-medium text-text-secondary md:hidden">
                                {scan.project_name}
                              </span>
                            )}
                            {sha && (
                              <code className="inline-flex items-center gap-1 rounded bg-background-secondary-default px-1.5 py-0.5 font-mono text-[11px] text-text-secondary">
                                <RiGitCommitLine className="size-3 text-text-tertiary" aria-hidden />
                                {sha}
                              </code>
                            )}
                            {when ? (
                              <span title={exactTime}>Scanned {when}</span>
                            ) : (
                              <span>{exactTime}</span>
                            )}
                            {scanning && (
                              <span className="font-medium text-accent-500">· {percent}%</span>
                            )}
                          </span>
                        </div>
                      </div>
                    </td>

                    {showProjectName && (
                      <td className="hidden md:table-cell">
                        {scan.project_name && pid ? (
                          <Link
                            to={`/user/projects/${pid}`}
                            onClick={(e) => e.stopPropagation()}
                            className="inline-flex items-center rounded-md px-1.5 py-0.5 text-body-2-medium text-text-secondary no-underline transition-colors hover:bg-background-secondary-default hover:text-text-primary"
                          >
                            {scan.project_name}
                          </Link>
                        ) : (
                          <span className="text-text-tertiary">{scan.project_name || "—"}</span>
                        )}
                      </td>
                    )}

                    <td>
                      <StatusDot
                        tone={scanStatusTone(scan.status)}
                        label={formatStatus(scan.status).toLowerCase()}
                      />
                    </td>

                    <td className="hidden sm:table-cell text-body-2-regular text-text-secondary">
                      {scanTriggerLabel(scan)}
                    </td>

                    <td>
                      {scanning ? (
                        <span className="inline-flex items-center gap-1.5 text-caption-1-medium text-text-secondary">
                          <OrbitLoader size="sm" />
                          Running
                        </span>
                      ) : findingsLabel === "—" || findingsLabel === "…" ? (
                        <span className="text-text-tertiary">{findingsLabel}</span>
                      ) : findingsLabel === "0" ? (
                        <Chip variant="caption" color="lime">
                          0 findings
                        </Chip>
                      ) : (
                        <Chip variant="caption" color={findingsChipColor(scan)}>
                          {findingsLabel} {findingsLabel === "1" ? "finding" : "findings"}
                        </Chip>
                      )}
                    </td>

                    <td className="hidden lg:table-cell tabular-nums text-body-2-regular text-text-secondary">
                      {formatScanDuration(scan)}
                    </td>

                    <td className="text-right">
                      {scanning && onCancel ? (
                        <BuiButton
                          type="button"
                          variant="danger"
                          size="xs"
                          disabled={!!scan.cancel_requested}
                          onClick={(e) => {
                            e.stopPropagation();
                            onCancel(scan.id);
                          }}
                        >
                          {scan.cancel_requested ? "Cancelling…" : "Cancel"}
                        </BuiButton>
                      ) : href ? (
                        <BuiButton
                          type="button"
                          variant="ghost"
                          size="small"
                          trailingIcon={RiArrowRightSLine}
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate(href);
                          }}
                        >
                          Report
                        </BuiButton>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </BuiTableCard>
  );
}
