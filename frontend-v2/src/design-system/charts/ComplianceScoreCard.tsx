import type { ComplianceFrameworkReport } from "@/lib/workspace";
import { cx } from "@/utils/cx";
import { Badge } from "../primitives/Badge";

export function ComplianceScoreCard({
  framework,
  className,
}: {
  framework: ComplianceFrameworkReport;
  className?: string;
}) {
  const score = Math.round(framework.readiness_score);
  const tone = score >= 85 ? "success" : score >= 60 ? "medium" : "critical";
  const barColor =
    score >= 85 ? "var(--status-ok-bar)" : score >= 60 ? "var(--sev-med-bar)" : "var(--sev-crit-bar)";

  return (
    <article
      className={cx(
        "flex flex-col justify-between gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="m-0 text-[14px] font-bold text-[var(--text-primary)]">{framework.name}</h3>
          <p className="m-0 mt-0.5 text-[12px] text-[var(--text-muted)]">{framework.verdict}</p>
        </div>
        <Badge tone={tone} mono>
          {score}%
        </Badge>
      </div>

      <div className="h-2.5 overflow-hidden rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]">
        <div
          className="h-full rounded-[3px] transition-[width] duration-300"
          style={{ width: `${Math.max(4, score)}%`, backgroundColor: barColor }}
        />
      </div>

      <div className="grid grid-cols-3 gap-2 text-center text-[11.5px]">
        <div className="rounded-[5px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] py-1.5">
          <span className="block font-mono font-bold text-[var(--status-ok-ink)]">{framework.pass_count}</span>
          <span className="text-[var(--text-muted)]">Pass</span>
        </div>
        <div className="rounded-[5px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] py-1.5">
          <span className="block font-mono font-bold text-[var(--sev-med-ink)]">{framework.warn_count}</span>
          <span className="text-[var(--text-muted)]">Warn</span>
        </div>
        <div className="rounded-[5px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] py-1.5">
          <span className="block font-mono font-bold text-[var(--sev-crit-ink)]">{framework.fail_count}</span>
          <span className="text-[var(--text-muted)]">Fail</span>
        </div>
      </div>
    </article>
  );
}
