import React from "react";
import type {
  FindingQuickFilter,
  ScanFindingPhase6A,
} from "../../types/phase6a";
import { Chip, type ChipColor } from "../boardui/Chip";

export const DeduplicationCalloutBanner: React.FC<{
  rawCount: number;
  correlatedCount: number;
  kevCount?: number;
}> = ({ rawCount, correlatedCount, kevCount = 0 }) => {
  const saved = Math.max(0, rawCount - correlatedCount);

  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border-table bg-status-blue-background/50 px-4 py-2.5 text-body-medium text-text-primary">
      <div className="flex items-center gap-2.5">
        <span className="inline-block size-2 rounded-full bg-accent-500 shadow-[0_0_6px_rgba(37,99,235,0.45)]" />
        <span>
          <strong className="text-text-primary">Correlated across security layers</strong> ·{" "}
          <span className="font-semibold text-status-blue-text">
            {correlatedCount} canonical findings
          </span>
          {saved > 0 && (
            <span className="text-text-secondary">
              {" "}
              ({saved} duplicate signals merged from {rawCount} raw alerts)
            </span>
          )}
        </span>
      </div>

      {kevCount > 0 && (
        <Chip variant="bold" color="rose">
          {kevCount} CISA KEV ACTIVE EXPLOIT{kevCount > 1 ? "S" : ""}
        </Chip>
      )}
    </div>
  );
};

export const Phase6AFindingBadges: React.FC<{
  finding: ScanFindingPhase6A;
}> = ({ finding }) => {
  const epssPct =
    finding.epss_score !== null && finding.epss_score !== undefined
      ? finding.epss_score * 100
      : null;

  const epssColor: ChipColor =
    epssPct !== null && epssPct >= 30
      ? "rose"
      : epssPct !== null && epssPct >= 10
        ? "yellow"
        : "neutral";

  return (
    <div className="inline-flex flex-wrap items-center gap-1.5">
      {finding.is_kev && (
        <Chip
          variant="caption"
          color="rose"
          className="font-bold uppercase tracking-wide"
          title={
            finding.kev_due_date
              ? `CISA KEV Mandate Due: ${finding.kev_due_date}`
              : "Listed in CISA Known Exploited Vulnerabilities Catalog"
          }
        >
          ACTIVE EXPLOIT · KEV
        </Chip>
      )}

      {finding.cve_id && (
        <Chip variant="caption" color="blue" className="font-mono font-semibold">
          {finding.cve_id}
        </Chip>
      )}

      {epssPct !== null && (
        <Chip
          variant="caption"
          color={epssColor}
          className="font-semibold tabular-nums"
          title={
            finding.epss_percentile
              ? `30-day exploit probability (${(finding.epss_percentile * 100).toFixed(1)}th percentile)`
              : "FIRST EPSS 30-day exploit probability"
          }
        >
          EPSS: {epssPct.toFixed(1)}%
        </Chip>
      )}

      {finding.engine_count > 1 && (
        <Chip
          variant="caption"
          color="lime"
          className="font-semibold cursor-help"
          title="Independently confirmed across multiple security analysis layers"
        >
          Cross-verified ({finding.engine_count}x)
        </Chip>
      )}

      {finding.effective_priority_score > 0 && (
        <Chip
          variant="caption"
          color="gray"
          className="font-mono font-semibold tabular-nums"
          title="Composite VERITAS Priority Score (Severity + CISA KEV + EPSS + Cross-Layer Consensus)"
        >
          P-Score: {finding.effective_priority_score.toFixed(1)}/10
        </Chip>
      )}

      {finding.sla_breached ? (
        <Chip variant="caption" color="rose" className="font-bold">
          SLA BREACHED
        </Chip>
      ) : finding.sla_due_at && finding.status === "open" ? (
        <Chip variant="caption" color="neutral">
          SLA: {Math.max(0, Math.ceil((new Date(finding.sla_due_at).getTime() - Date.now()) / 86400000))}d left
        </Chip>
      ) : null}
    </div>
  );
};

export const FindingQuickFilterBar: React.FC<{
  activeFilter: FindingQuickFilter;
  onSelectFilter: (filter: FindingQuickFilter) => void;
  findings: ScanFindingPhase6A[];
}> = ({ activeFilter, onSelectFilter, findings }) => {
  const kevCount = findings.filter((f) => f.is_kev).length;
  const highEpssCount = findings.filter(
    (f) => (f.epss_score ?? 0) >= 0.1
  ).length;
  const multiEngineCount = findings.filter((f) => f.engine_count >= 2).length;
  const licenseCount = findings.filter(
    (f) => f.category === "license" || f.engine === "trivy_license"
  ).length;

  const chips: Array<{
    id: FindingQuickFilter;
    label: string;
    count: number;
    activeClass: string;
  }> = [
    {
      id: "all",
      label: "All",
      count: findings.length,
      activeClass: "bg-button-primary text-text-white border-transparent shadow-xs",
    },
    {
      id: "kev",
      label: "Actively Exploited (KEV)",
      count: kevCount,
      activeClass: "bg-rose-600 text-white border-rose-600 shadow-xs",
    },
    {
      id: "high_epss",
      label: "High EPSS (>10%)",
      count: highEpssCount,
      activeClass: "bg-amber-600 text-white border-amber-600 shadow-xs",
    },
    {
      id: "multi_engine",
      label: "Cross-Layer Confirmed (2+)",
      count: multiEngineCount,
      activeClass: "bg-emerald-600 text-white border-emerald-600 shadow-xs",
    },
    {
      id: "license",
      label: "License Risks",
      count: licenseCount,
      activeClass: "bg-purple-600 text-white border-purple-600 shadow-xs",
    },
  ];

  return (
    <div className="mb-3.5 flex flex-wrap items-center gap-2">
      {chips.map((chip) => {
        const isActive = activeFilter === chip.id;
        return (
          <button
            key={chip.id}
            type="button"
            onClick={() => onSelectFilter(chip.id)}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-3 py-1.5 text-caption-1-semibold transition-all ${
              isActive
                ? chip.activeClass
                : "border-border-button-default bg-background-primary-default text-text-secondary hover:bg-background-secondary-default hover:text-text-primary"
            }`}
          >
            <span>{chip.label}</span>
            <span
              className={`rounded-full px-1.5 py-0.5 text-[11px] font-bold tabular-nums ${
                isActive
                  ? "bg-white/25 text-white"
                  : "bg-background-secondary-default text-text-secondary"
              }`}
            >
              {chip.count}
            </span>
          </button>
        );
      })}
    </div>
  );
};
