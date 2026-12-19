import { RiFireFill, RiLinksLine, RiShieldFlashLine, RiTimeLine } from "@remixicon/react";
import { AlertBanner, Badge } from "@/design-system";

export function DeduplicationCalloutBanner({
  rawCount,
  correlatedCount,
  kevCount,
}: {
  rawCount: number;
  correlatedCount: number;
  kevCount: number;
}) {
  const reduced = Math.max(0, rawCount - correlatedCount);
  const pct = rawCount > 0 ? Math.round((reduced / rawCount) * 100) : 0;

  return (
    <AlertBanner
      tone={kevCount > 0 ? "warning" : "info"}
      title="Cross-Engine Correlation & Threat Intel Enrichment"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span>
          Merged <strong className="font-mono">{rawCount}</strong> raw alerts into{" "}
          <strong className="font-mono">{correlatedCount}</strong> unique findings
          {reduced > 0 ? ` (${pct}% noise reduction)` : ""}.
        </span>
        {kevCount > 0 ? (
          <Badge tone="critical" size="sm">
            <RiFireFill className="size-3" aria-hidden="true" />
            {kevCount} CISA KEV Actively Exploited
          </Badge>
        ) : null}
      </div>
    </AlertBanner>
  );
}

function daysRemaining(dueIso?: string | null): number | null {
  if (!dueIso) return null;
  const dueMs = new Date(dueIso).getTime();
  if (Number.isNaN(dueMs)) return null;
  return Math.ceil((dueMs - Date.now()) / (1000 * 60 * 60 * 24));
}

export type Phase6AExtendedFinding = {
  is_kev?: boolean;
  epss_score?: number | null;
  sla_due_at?: string | null;
  engine_count?: number | null;
  matched_engines?: string[] | null;
  exploit_available?: boolean;
  sla_breached?: boolean;
  compliance_tags?: string[];
};

export function Phase6AFindingBadges({ finding }: { finding: Phase6AExtendedFinding }) {
  const epssPct = typeof finding.epss_score === "number" ? Math.round(finding.epss_score * 1000) / 10 : null;
  const slaDays = daysRemaining(finding.sla_due_at);
  const enginesCount = finding.engine_count ?? finding.matched_engines?.length ?? 1;

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {finding.is_kev ? (
        <Badge tone="critical" size="sm">
          <RiFireFill className="size-3" aria-hidden="true" />
          CISA KEV
        </Badge>
      ) : null}

      {epssPct !== null && epssPct >= 5 ? (
        <Badge tone={epssPct >= 25 ? "high" : "medium"} size="sm" mono>
          <RiShieldFlashLine className="size-3" aria-hidden="true" />
          EPSS {epssPct.toFixed(1)}%
        </Badge>
      ) : null}

      {enginesCount >= 2 ? (
        <Badge tone="ai" size="sm">
          <RiLinksLine className="size-3" aria-hidden="true" />
          ×{enginesCount} engines
        </Badge>
      ) : null}

      {finding.exploit_available && !finding.is_kev ? (
        <Badge tone="high" size="sm">Exploit available</Badge>
      ) : null}

      {finding.sla_breached || (slaDays !== null && slaDays < 0) ? (
        <Badge tone="critical" size="sm">
          <RiTimeLine className="size-3" aria-hidden="true" />
          SLA Overdue
        </Badge>
      ) : slaDays !== null ? (
        <Badge tone={slaDays <= 3 ? "high" : "neutral"} size="sm" mono>
          SLA {slaDays}d
        </Badge>
      ) : null}

      {(finding.compliance_tags || []).slice(0, 2).map((tag) => (
        <Badge key={tag} tone="neutral" size="sm" mono>
          {tag}
        </Badge>
      ))}
    </div>
  );
}
