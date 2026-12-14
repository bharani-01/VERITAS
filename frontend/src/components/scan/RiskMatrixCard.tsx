import React, { useMemo, useState } from "react";
import { RiArrowRightSLine } from "@remixicon/react";
import type { Finding } from "../../lib/workspace";
import { cx } from "@/utils/cx";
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
      description: "High impact flaw with proven exploit vector or cross-layer confirmation. Remediate in 7-14 days.",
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

const IMPACT_METADATA: Record<number, { title: string; short: string; subtitle: string }> = {
  5: { title: "5 · Catastrophic", short: "5 · Critical", subtitle: "Critical CVE / Full Takeover" },
  4: { title: "4 · Major", short: "4 · Major", subtitle: "High Impact / Data Breach" },
  3: { title: "3 · Moderate", short: "3 · Moderate", subtitle: "Medium / Logic Privilege" },
  2: { title: "2 · Minor", short: "2 · Minor", subtitle: "Low / Limited Leak" },
  1: { title: "1 · Negligible", short: "1 · Info", subtitle: "Info / Best Practice" },
};

const LIKELIHOOD_METADATA: Record<number, { title: string; short: string; subtitle: string }> = {
  1: { title: "1 · Rare", short: "Rare", subtitle: "Theoretical / Air-gapped" },
  2: { title: "2 · Unlikely", short: "Unlikely", subtitle: "Auth Required / Low Exploit" },
  3: { title: "3 · Possible", short: "Possible", subtitle: "Known Public Exploit Path" },
  4: { title: "4 · Likely", short: "Likely", subtitle: "High EPSS / Confirmed (2+)" },
  5: { title: "5 · Almost Certain", short: "Certain", subtitle: "Actively Exploited (KEV)" },
};

export function RiskMatrixCard({
  findings,
  selectedCell,
  onSelectCell,
  className,
}: {
  findings: Finding[];
  selectedCell: RiskCellCoord | null;
  onSelectCell: (cell: RiskCellCoord | null) => void;
  className?: string;
}) {
  const [tiersOpen, setTiersOpen] = useState(false);
  const { grid, activeOpenCount } = useMemo(() => {
    const matrix: Record<string, number> = {};
    let total = 0;

    for (const f of findings) {
      if (f.status !== "false_positive" && f.status !== "fixed") {
        const { likelihood, impact } = computeFindingRiskCell(f);
        const key = `${likelihood}-${impact}`;
        matrix[key] = (matrix[key] || 0) + 1;
        total += 1;
      }
    }

    return { grid: matrix, activeOpenCount: total };
  }, [findings]);

  const activeTier = selectedCell ? getRiskTier(selectedCell.likelihood, selectedCell.impact) : null;

  return (
    <section
      aria-label="Risk Assessment Matrix"
      className={cx(
        "flex h-full flex-col justify-between gap-2.5 rounded-xl border border-separator-border bg-background-secondary-default p-3.5 text-text-primary",
        className,
      )}
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border pb-2">
        <div className="flex items-center gap-2">
          <h4 className="m-0 text-body-semibold text-text-primary">Risk matrix</h4>
          <span className="text-caption-1-regular text-text-tertiary">
            {activeOpenCount} open · click cell to filter
          </span>
        </div>

        <div className="flex items-center gap-2">
          {selectedCell ? (
            <BuiButton type="button" variant="danger" size="xs" onClick={() => onSelectCell(null)}>
              Clear L{selectedCell.likelihood}×I{selectedCell.impact}
            </BuiButton>
          ) : null}
          <button
            type="button"
            onClick={() => setTiersOpen((prev) => !prev)}
            className="inline-flex cursor-pointer items-center gap-1 border-0 bg-transparent p-0 text-caption-1-medium text-text-secondary hover:text-text-primary"
          >
            <RiArrowRightSLine
              className={cx("size-3.5 transition-transform duration-150", tiersOpen && "rotate-90")}
              aria-hidden
            />
            <span>Legend</span>
          </button>
        </div>
      </div>

      {/* Active filter notification */}
      {selectedCell && activeTier ? (
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-caption-1-medium"
          style={{
            backgroundColor: activeTier.bg,
            border: `1px solid ${activeTier.border}`,
            color: activeTier.color,
          }}
        >
          <span>
            <strong>{activeTier.name}</strong> (L{selectedCell.likelihood} × I{selectedCell.impact})
          </span>
          <button
            type="button"
            onClick={() => onSelectCell(null)}
            className="cursor-pointer border-0 bg-transparent p-0 font-semibold underline"
            style={{ color: activeTier.color }}
          >
            Reset
          </button>
        </div>
      ) : null}

      {/* Compact 5x5 grid — empty cells stay subtle so populated risk hot-spots stand out */}
      <div className="overflow-x-auto">
        <div className="grid min-w-[330px] grid-cols-[88px_repeat(5,minmax(0,1fr))] gap-1">
          <div className="flex items-center justify-end pr-1.5 text-[10px] font-semibold tracking-wider text-text-tertiary uppercase">
            <span>Imp \ Lik</span>
          </div>
          {[1, 2, 3, 4, 5].map((l) => (
            <div
              key={l}
              title={`${LIKELIHOOD_METADATA[l].title}: ${LIKELIHOOD_METADATA[l].subtitle}`}
              className="py-0.5 text-center text-[11px] font-semibold text-text-secondary"
            >
              {LIKELIHOOD_METADATA[l].short}
            </div>
          ))}

          {[5, 4, 3, 2, 1].map((impact) => (
            <React.Fragment key={impact}>
              <div
                title={`${IMPACT_METADATA[impact].title}: ${IMPACT_METADATA[impact].subtitle}`}
                className="flex items-center pr-1.5 text-caption-1-medium whitespace-nowrap text-text-secondary"
              >
                {IMPACT_METADATA[impact].short}
              </div>

              {[1, 2, 3, 4, 5].map((likelihood) => {
                const count = grid[`${likelihood}-${impact}`] || 0;
                const isSelected =
                  selectedCell?.likelihood === likelihood && selectedCell?.impact === impact;
                const tier = getRiskTier(likelihood, impact);
                const score = likelihood * impact;
                const hasFindings = count > 0;

                return (
                  <button
                    key={`${likelihood}-${impact}`}
                    type="button"
                    onClick={() => onSelectCell(isSelected ? null : { likelihood, impact })}
                    className={cx(
                      "relative flex h-8 cursor-pointer items-center justify-center rounded-md outline-none transition-all duration-150",
                      isSelected
                        ? "scale-[1.03] ring-2 ring-border-focus-ring"
                        : hasFindings
                          ? "hover:brightness-95"
                          : "hover:bg-background-primary-default",
                    )}
                    style={{
                      backgroundColor: hasFindings ? tier.bg : "var(--color-background-primary-default)",
                      border: isSelected
                        ? "2px solid var(--color-accent-500)"
                        : hasFindings
                          ? `1px solid ${tier.border}`
                          : "1px solid var(--color-separator-border)",
                    }}
                    title={`Likelihood ${likelihood} × Impact ${impact} = Score ${score}/25 (${tier.name})\n${count} finding${count === 1 ? "" : "s"}\nClick to filter`}
                  >
                    {hasFindings ? (
                      <span
                        className="h-5 min-w-5 rounded-full px-1.5 text-center text-[11px] leading-5 font-semibold shadow-xs tabular-nums"
                        style={{
                          backgroundColor: tier.badgeBg,
                          color: tier.badgeColor,
                        }}
                      >
                        {count}
                      </span>
                    ) : (
                      <span
                        className="text-[10px] font-medium tabular-nums"
                        style={{ color: tier.color, opacity: 0.45 }}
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

      {tiersOpen && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-separator-border pt-2 text-[11px] font-medium">
          <div className="flex items-center gap-1">
            <span className="inline-block size-2 rounded-[2px] bg-rose-600" />
            <span className="text-status-rose-text">Extreme (16–25)</span>
          </div>
          <div className="flex items-center gap-1">
            <span className="inline-block size-2 rounded-[2px] bg-orange-600" />
            <span className="text-status-orange-text">High (10–15)</span>
          </div>
          <div className="flex items-center gap-1">
            <span className="inline-block size-2 rounded-[2px] bg-amber-600" />
            <span className="text-status-yellow-text">Medium (5–9)</span>
          </div>
          <div className="flex items-center gap-1">
            <span className="inline-block size-2 rounded-[2px] bg-lime-600" />
            <span className="text-status-lime-text">Low (1–4)</span>
          </div>
        </div>
      )}
    </section>
  );
}
