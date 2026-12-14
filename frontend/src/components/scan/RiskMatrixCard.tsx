import React, { useMemo, useState } from "react";
import { RiArrowRightSLine } from "@remixicon/react";
import type { Finding } from "../../lib/workspace";
import { BuiButton } from "../boardui/Button";

export type RiskCellCoord = { likelihood: number; impact: number };

export function computeFindingRiskCell(finding: Finding): RiskCellCoord {
  const sev = (finding.severity || "info").toLowerCase();
  const impact =
    sev === "critical" ? 5 : sev === "high" ? 4 : sev === "medium" ? 3 : sev === "low" ? 2 : 1;

  const epss = finding.epss_score ?? 0;
  const conf = (finding.confidence_level || "medium").toLowerCase();
  const engineCount = finding.engine_count ?? finding.matched_engines?.length ?? 1;

  let likelihood = 2;
  if (finding.is_kev || epss >= 0.3) {
    likelihood = 5;
  } else if (epss >= 0.1 || (conf === "high" && engineCount >= 2) || finding.engine === "veritas_dast") {
    likelihood = 4;
  } else if (epss >= 0.02 || conf === "high") {
    likelihood = 3;
  } else if (conf === "medium") {
    likelihood = 2;
  } else {
    likelihood = 1;
  }

  return { likelihood, impact };
}

export type RiskTierInfo = {
  tier: "extreme" | "high" | "medium" | "low";
  name: string;
  bg: string;
  border: string;
  color: string;
  badgeBg: string;
  badgeColor: string;
  description: string;
};

export function getRiskTier(likelihood: number, impact: number): RiskTierInfo {
  const product = likelihood * impact;
  if (product >= 16 || (impact === 5 && likelihood >= 3)) {
    return {
      tier: "extreme",
      name: "Extreme Risk",
      bg: "var(--color-status-rose-background)",
      border: "color-mix(in srgb, var(--color-status-rose-text) 28%, transparent)",
      color: "var(--color-status-rose-text)",
      badgeBg: "var(--color-rose-600)",
      badgeColor: "#ffffff",
      description: "Critical CVE / RCE with verified active exploitability (KEV / high EPSS). Immediate 24h SLA.",
    };
  }
  if (product >= 10) {
    return {
      tier: "high",
      name: "High Risk",
      bg: "var(--color-status-orange-background)",
      border: "color-mix(in srgb, var(--color-status-orange-text) 28%, transparent)",
      color: "var(--color-status-orange-text)",
      badgeBg: "var(--color-orange-600)",
      badgeColor: "#ffffff",
      description: "High impact flaw with proven exploit vector or multi-engine confirmation. Remediate in 7-14 days.",
    };
  }
  if (product >= 5) {
    return {
      tier: "medium",
      name: "Medium Risk",
      bg: "var(--color-status-yellow-background)",
      border: "color-mix(in srgb, var(--color-status-yellow-text) 28%, transparent)",
      color: "var(--color-status-yellow-text)",
      badgeBg: "var(--color-amber-600)",
      badgeColor: "#ffffff",
      description: "Moderate impact; requires specific preconditions or complex chained exploit conditions.",
    };
  }
  return {
    tier: "low",
    name: "Low Risk",
    bg: "var(--color-status-lime-background)",
    border: "color-mix(in srgb, var(--color-status-lime-text) 28%, transparent)",
    color: "var(--color-status-lime-text)",
    badgeBg: "var(--color-lime-600)",
    badgeColor: "#ffffff",
    description: "Low severity, informational disclosure, or security hygiene hardening recommendations.",
  };
}

const IMPACT_METADATA: Record<number, { title: string; subtitle: string }> = {
  5: { title: "5 · Catastrophic", subtitle: "Critical CVE / Full Takeover" },
  4: { title: "4 · Major", subtitle: "High Impact / Data Breach" },
  3: { title: "3 · Moderate", subtitle: "Medium / Logic Privilege" },
  2: { title: "2 · Minor", subtitle: "Low / Limited Leak" },
  1: { title: "1 · Negligible", subtitle: "Info / Best Practice" },
};

const LIKELIHOOD_METADATA: Record<number, { title: string; subtitle: string }> = {
  1: { title: "1 · Rare", subtitle: "Theoretical / Air-gapped" },
  2: { title: "2 · Unlikely", subtitle: "Auth Required / Low Exploit" },
  3: { title: "3 · Possible", subtitle: "Known Public Exploit Path" },
  4: { title: "4 · Likely", subtitle: "High EPSS / Confirmed (2+)" },
  5: { title: "5 · Almost Certain", subtitle: "Actively Exploited (KEV)" },
};

export function RiskMatrixCard({
  findings,
  selectedCell,
  onSelectCell,
}: {
  findings: Finding[];
  selectedCell: RiskCellCoord | null;
  onSelectCell: (cell: RiskCellCoord | null) => void;
}) {
  const [tiersOpen, setTiersOpen] = useState(false);
  const { grid } = useMemo(() => {
    const matrix: Record<string, number> = {};

    for (const f of findings) {
      if (f.status !== "false_positive" && f.status !== "fixed") {
        const { likelihood, impact } = computeFindingRiskCell(f);
        const key = `${likelihood}-${impact}`;
        matrix[key] = (matrix[key] || 0) + 1;
      }
    }

    return { grid: matrix };
  }, [findings]);

  const activeTier = selectedCell ? getRiskTier(selectedCell.likelihood, selectedCell.impact) : null;

  return (
    <div className="mb-4 rounded-2xl bg-background-secondary-default p-4 text-text-primary">
      {/* Header bar */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3 border-b border-border-table pb-2.5">
        <h4 className="m-0 text-body-semibold text-text-primary">Risk Assessment Matrix</h4>

        {selectedCell ? (
          <BuiButton type="button" variant="danger" size="xs" onClick={() => onSelectCell(null)}>
            Clear Filter (L{selectedCell.likelihood} × I{selectedCell.impact})
          </BuiButton>
        ) : null}
      </div>

      {/* Active filter notification banner */}
      {selectedCell && activeTier ? (
        <div
          className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl px-3 py-2 text-caption-1-medium"
          style={{
            backgroundColor: activeTier.bg,
            border: `1px solid ${activeTier.border}`,
            color: activeTier.color,
          }}
        >
          <div>
            <strong>Active Matrix Filter:</strong> {activeTier.name} — Likelihood {selectedCell.likelihood} × Impact{" "}
            {selectedCell.impact} (Score: {selectedCell.likelihood * selectedCell.impact}/25).{" "}
            <span className="opacity-90">{activeTier.description}</span>
          </div>
          <button
            type="button"
            onClick={() => onSelectCell(null)}
            className="cursor-pointer border-0 bg-transparent px-1.5 py-0.5 font-semibold underline"
            style={{ color: activeTier.color }}
          >
            Reset filter
          </button>
        </div>
      ) : null}

      {/* Grid container */}
      <div className="overflow-x-auto pb-0.5">
        <div className="grid w-full grid-cols-[125px_repeat(5,minmax(0,1fr))] gap-1.5">
          {/* Header Row: Column Titles (Likelihood Levels) */}
          <div className="flex items-center justify-end px-2 py-1 text-[11px] font-semibold uppercase tracking-wide text-text-tertiary">
            <span>Impact ↓ \ Likelihood →</span>
          </div>
          {[1, 2, 3, 4, 5].map((l) => (
            <div
              key={l}
              title={`${LIKELIHOOD_METADATA[l].title}: ${LIKELIHOOD_METADATA[l].subtitle}`}
              className="py-1.5 px-0.5 text-center text-caption-1-semibold text-text-secondary"
            >
              {l === 5 ? "5 · Certain" : LIKELIHOOD_METADATA[l].title}
            </div>
          ))}

          {/* Impact Rows 5 down to 1 */}
          {[5, 4, 3, 2, 1].map((impact) => (
            <React.Fragment key={impact}>
              {/* Row Header: Impact Level */}
              <div
                title={`${IMPACT_METADATA[impact].title}: ${IMPACT_METADATA[impact].subtitle}`}
                className="flex items-center px-2 py-1 text-caption-1-semibold text-text-secondary whitespace-nowrap"
              >
                {IMPACT_METADATA[impact].title}
              </div>

              {/* 5 Likelihood Columns for this Impact */}
              {[1, 2, 3, 4, 5].map((likelihood) => {
                const count = grid[`${likelihood}-${impact}`] || 0;
                const isSelected =
                  selectedCell?.likelihood === likelihood && selectedCell?.impact === impact;
                const tier = getRiskTier(likelihood, impact);
                const score = likelihood * impact;

                return (
                  <button
                    key={`${likelihood}-${impact}`}
                    type="button"
                    onClick={() => onSelectCell(isSelected ? null : { likelihood, impact })}
                    className={`relative flex h-10 cursor-pointer items-center justify-center rounded-lg outline-none transition-all duration-150 ${
                      isSelected ? "scale-[1.03] ring-2 ring-border-focus-ring" : "hover:brightness-95"
                    }`}
                    style={{
                      backgroundColor: tier.bg,
                      border: isSelected
                        ? "2px solid var(--color-accent-500)"
                        : `1px solid ${tier.border}`,
                    }}
                    title={`Likelihood ${likelihood} × Impact ${impact} = Score ${score}/25 (${tier.name})\n${count} finding${count === 1 ? "" : "s"}\nClick to filter`}
                  >
                    {count > 0 ? (
                      <span
                        className="h-[22px] min-w-[22px] rounded-full px-1.5 text-center text-caption-1-semibold leading-[22px] shadow-xs tabular-nums"
                        style={{
                          backgroundColor: tier.badgeBg,
                          color: tier.badgeColor,
                        }}
                      >
                        {count}
                      </span>
                    ) : (
                      <span
                        className="text-[11px] font-semibold opacity-40 tabular-nums"
                        style={{ color: tier.color }}
                      >
                        {score}
                      </span>
                    )}
                  </button>
                );
              })}
            </React.Fragment>
          ))}
        </div>
      </div>

      {/* Expandable Severity Tiers */}
      <div className="mt-3 flex flex-col gap-2 border-t border-border-table pt-2.5">
        <button
          type="button"
          onClick={() => setTiersOpen((prev) => !prev)}
          className="inline-flex w-fit cursor-pointer items-center gap-1.5 border-0 bg-transparent p-0 text-caption-1-semibold text-text-secondary hover:text-text-primary"
        >
          <RiArrowRightSLine
            className={`size-4 transition-transform duration-150 ${tiersOpen ? "rotate-90" : ""}`}
            aria-hidden
          />
          <span>{tiersOpen ? "Hide Severity Tiers" : "Severity Tiers"}</span>
        </button>

        {tiersOpen && (
          <div className="flex flex-wrap items-center gap-4 pt-1 text-caption-1-medium">
            <div className="flex items-center gap-1.5">
              <span className="inline-block size-2.5 rounded-[3px] bg-rose-600" />
              <span className="font-semibold text-status-rose-text">Extreme (16–25)</span>
              <span className="text-text-tertiary">— Active KEV / Critical (24h SLA)</span>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="inline-block size-2.5 rounded-[3px] bg-orange-600" />
              <span className="font-semibold text-status-orange-text">High (10–15)</span>
              <span className="text-text-tertiary">— High Impact / Confirmed (7–14d SLA)</span>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="inline-block size-2.5 rounded-[3px] bg-amber-600" />
              <span className="font-semibold text-status-yellow-text">Medium (5–9)</span>
              <span className="text-text-tertiary">— Moderate Flaws</span>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="inline-block size-2.5 rounded-[3px] bg-lime-600" />
              <span className="font-semibold text-status-lime-text">Low (1–4)</span>
              <span className="text-text-tertiary">— Hygiene &amp; Hardening</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
