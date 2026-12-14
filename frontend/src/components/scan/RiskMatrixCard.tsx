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
      badgeBg: "var(--color-rose-500)",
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
      badgeBg: "var(--color-orange-500)",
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
      badgeBg: "var(--color-amber-500)",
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
    badgeBg: "var(--color-lime-500)",
    badgeColor: "#ffffff",
    description: "Low severity, informational disclosure, or security hygiene hardening recommendations.",
  };
}

const IMPACT_METADATA: Record<number, { title: string; short: string; subtitle: string }> = {
  5: { title: "5 · Catastrophic", short: "Critical", subtitle: "Critical CVE / Full Takeover" },
  4: { title: "4 · Major", short: "Major", subtitle: "High Impact / Data Breach" },
  3: { title: "3 · Moderate", short: "Moderate", subtitle: "Medium / Logic Privilege" },
  2: { title: "2 · Minor", short: "Minor", subtitle: "Low / Limited Leak" },
  1: { title: "1 · Negligible", short: "Info", subtitle: "Info / Best Practice" },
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
  const [hoveredCell, setHoveredCell] = useState<RiskCellCoord | null>(null);

  const { grid, activeOpenCount, maxCellCount } = useMemo(() => {
    const matrix: Record<string, number> = {};
    let total = 0;
    let peak = 1;

    for (const f of findings) {
      if (f.status !== "false_positive" && f.status !== "fixed") {
        const { likelihood, impact } = computeFindingRiskCell(f);
        const key = `${likelihood}-${impact}`;
        const nextVal = (matrix[key] || 0) + 1;
        matrix[key] = nextVal;
        if (nextVal > peak) peak = nextVal;
        total += 1;
      }
    }

    return { grid: matrix, activeOpenCount: total, maxCellCount: peak };
  }, [findings]);

  const inspectCoord = hoveredCell || selectedCell;
  const inspectTier = inspectCoord ? getRiskTier(inspectCoord.likelihood, inspectCoord.impact) : null;
  const inspectCount = inspectCoord ? grid[`${inspectCoord.likelihood}-${inspectCoord.impact}`] || 0 : 0;

  return (
    <section
      aria-label="Risk Constellation Matrix"
      className={cx(
        "flex h-full flex-col justify-between gap-3 rounded-xl border border-separator-border bg-background-secondary-default px-4 pt-3.5 pb-3 text-text-primary",
        className,
      )}
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-col gap-0.5">
          <p className="m-0 text-headline-semibold text-text-primary">Risk exposure map</p>
          <span className="text-caption-1-regular text-text-secondary">
            {activeOpenCount} open · click an orb to filter findings
          </span>
        </div>

        <div className="flex items-center gap-2">
          {selectedCell ? (
            <BuiButton type="button" variant="danger" size="xs" onClick={() => onSelectCell(null)}>
              Clear filter
            </BuiButton>
          ) : null}
          <button
            type="button"
            onClick={() => setTiersOpen((prev) => !prev)}
            className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-border-button-default bg-background-primary-default px-2 py-1 text-caption-1-medium text-text-secondary shadow-2xs transition-colors hover:text-text-primary"
          >
            <RiArrowRightSLine
              className={cx("size-3.5 transition-transform duration-150", tiersOpen && "rotate-90")}
              aria-hidden
            />
            <span>Legend</span>
          </button>
        </div>
      </div>

      {/* Constellation Coordinate Plot (no Excel box lines) */}
      <div className="rounded-xl border border-separator-border/70 bg-background-inner-default/75 p-3">
        <div className="overflow-x-auto">
          <div className="grid min-w-[300px] grid-cols-[68px_repeat(5,minmax(0,1fr))] items-center gap-y-1.5">
            {[5, 4, 3, 2, 1].map((impact) => (
              <React.Fragment key={impact}>
                <div
                  title={`${IMPACT_METADATA[impact].title}: ${IMPACT_METADATA[impact].subtitle}`}
                  className="pr-2 text-right text-caption-1-medium whitespace-nowrap text-text-tertiary"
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
                  const ratio = hasFindings ? count / maxCellCount : 0;
                  const orbPx = hasFindings ? Math.round(26 + ratio * 10) : 8;

                  return (
                    <div key={`${likelihood}-${impact}`} className="relative flex h-9 items-center justify-center">
                      <button
                        type="button"
                        onMouseEnter={() => setHoveredCell({ likelihood, impact })}
                        onMouseLeave={() => setHoveredCell(null)}
                        onClick={() => onSelectCell(isSelected ? null : { likelihood, impact })}
                        aria-label={`${IMPACT_METADATA[impact].title} impact, ${LIKELIHOOD_METADATA[likelihood].title} likelihood: ${count} findings`}
                        className={cx(
                          "group relative flex cursor-pointer items-center justify-center rounded-full border-0 transition-transform duration-150 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                          hasFindings ? "hover:scale-110" : "hover:scale-150",
                          isSelected && "scale-110 ring-2 ring-accent-500 ring-offset-2 ring-offset-background-primary-default",
                        )}
                        style={{
                          width: orbPx,
                          height: orbPx,
                          backgroundColor: hasFindings ? tier.badgeBg : tier.badgeBg,
                          opacity: hasFindings ? 1 : 0.25,
                          boxShadow: hasFindings ? `0 0 0 5px ${tier.bg}` : undefined,
                          color: "#ffffff",
                        }}
                        title={`${LIKELIHOOD_METADATA[likelihood].title} × ${IMPACT_METADATA[impact].title} (${score}/25 · ${tier.name})\n${count} finding${count === 1 ? "" : "s"}`}
                      >
                        {hasFindings ? (
                          <span className="text-caption-1-semibold leading-none tabular-nums">{count}</span>
                        ) : null}
                      </button>
                    </div>
                  );
                })}
              </React.Fragment>
            ))}

            <div className="pr-2 pt-1 text-right text-[10px] font-semibold tracking-wider text-text-tertiary uppercase">
              Lik →
            </div>
            {[1, 2, 3, 4, 5].map((l) => (
              <div
                key={l}
                title={`${LIKELIHOOD_METADATA[l].title}: ${LIKELIHOOD_METADATA[l].subtitle}`}
                className="pt-1 text-center text-[11px] font-medium text-text-tertiary"
              >
                {LIKELIHOOD_METADATA[l].short}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live readout / legend bar */}
      {inspectCoord && inspectTier ? (
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl px-3 py-2 text-caption-1-medium"
          style={{
            backgroundColor: inspectTier.bg,
            border: `1px solid ${inspectTier.border}`,
            color: inspectTier.color,
          }}
        >
          <span>
            <strong>{inspectTier.name}</strong> · {IMPACT_METADATA[inspectCoord.impact].short} ×{" "}
            {LIKELIHOOD_METADATA[inspectCoord.likelihood].short} ({inspectCount} finding
            {inspectCount === 1 ? "" : "s"})
          </span>
          {selectedCell ? (
            <button
              type="button"
              onClick={() => onSelectCell(null)}
              className="cursor-pointer border-0 bg-transparent p-0 font-semibold underline"
              style={{ color: inspectTier.color }}
            >
              Reset
            </button>
          ) : null}
        </div>
      ) : tiersOpen ? (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-caption-1-medium">
          <span className="inline-flex items-center gap-1.5 text-status-rose-text">
            <span className="size-2 rounded-full bg-rose-500" />
            Extreme (16–25)
          </span>
          <span className="inline-flex items-center gap-1.5 text-status-orange-text">
            <span className="size-2 rounded-full bg-orange-500" />
            High (10–15)
          </span>
          <span className="inline-flex items-center gap-1.5 text-status-yellow-text">
            <span className="size-2 rounded-full bg-amber-500" />
            Medium (5–9)
          </span>
          <span className="inline-flex items-center gap-1.5 text-status-lime-text">
            <span className="size-2 rounded-full bg-lime-500" />
            Low (1–4)
          </span>
        </div>
      ) : (
        <div className="flex items-center justify-between text-caption-1-regular text-text-tertiary">
          <span>Top-right indicates highest likelihood &amp; blast radius</span>
          <span>5×5 grid</span>
        </div>
      )}
    </section>
  );
}
