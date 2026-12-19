import React, { useMemo, useState } from "react";
import { RiArrowRightSLine } from "@remixicon/react";
import type { Finding } from "@/lib/workspace";
import { cx } from "@/utils/cx";
import { Button } from "../primitives/Button";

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

export function getRiskTier(likelihood: number, impact: number) {
  const product = likelihood * impact;
  if (product >= 16 || (impact === 5 && likelihood >= 3)) {
    return {
      name: "Extreme Risk",
      bg: "var(--sev-crit-bg)",
      border: "var(--sev-crit-border)",
      text: "var(--sev-crit-ink)",
      orb: "var(--sev-crit-bar)",
    };
  }
  if (product >= 10) {
    return {
      name: "High Risk",
      bg: "var(--sev-high-bg)",
      border: "var(--sev-high-border)",
      text: "var(--sev-high-ink)",
      orb: "var(--sev-high-bar)",
    };
  }
  if (product >= 5) {
    return {
      name: "Medium Risk",
      bg: "var(--sev-med-bg)",
      border: "var(--sev-med-border)",
      text: "var(--sev-med-ink)",
      orb: "var(--sev-med-bar)",
    };
  }
  return {
    name: "Low Risk",
    bg: "var(--status-ok-bg)",
    border: "var(--status-ok-border)",
    text: "var(--status-ok-ink)",
    orb: "var(--status-ok-bar)",
  };
}

const IMPACT_META: Record<number, { short: string; title: string }> = {
  5: { short: "Critical", title: "5 · Catastrophic" },
  4: { short: "Major", title: "4 · Major" },
  3: { short: "Moderate", title: "3 · Moderate" },
  2: { short: "Minor", title: "2 · Minor" },
  1: { short: "Info", title: "1 · Negligible" },
};

const LIKELIHOOD_META: Record<number, { short: string; title: string }> = {
  1: { short: "Rare", title: "1 · Rare" },
  2: { short: "Unlikely", title: "2 · Unlikely" },
  3: { short: "Possible", title: "3 · Possible" },
  4: { short: "Likely", title: "4 · Likely" },
  5: { short: "Certain", title: "5 · Almost Certain (KEV)" },
};

export function RiskMatrixChart({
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
      aria-label="5x5 Risk Constellation Matrix"
      className={cx(
        "v-panel-calibrated flex h-full flex-col justify-between gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4",
        className,
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-col gap-0.5">
          <h2 className="m-0 text-[14px] font-semibold text-[var(--text-primary)]">5×5 Risk Constellation</h2>
          <p className="m-0 text-[12px] text-[var(--text-muted)]">
            {activeOpenCount} open · click an orb to filter findings
          </p>
        </div>

        <div className="flex items-center gap-2">
          {selectedCell ? (
            <Button variant="danger" size="xs" onClick={() => onSelectCell(null)}>
              Reset matrix
            </Button>
          ) : null}
          <button
            type="button"
            onClick={() => setTiersOpen((p) => !p)}
            className="inline-flex cursor-pointer items-center gap-1 rounded-[5px] border border-[var(--border-control)] bg-[var(--bg-subtle)] px-2 py-1 text-[11.5px] font-semibold text-[var(--text-primary)] outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]"
          >
            <RiArrowRightSLine className={cx("size-3.5 transition-transform", tiersOpen && "rotate-90")} aria-hidden="true" />
            <span>Legend</span>
          </button>
        </div>
      </div>

      <div className="overflow-x-auto">
        <div className="grid min-w-[290px] grid-cols-[62px_repeat(5,minmax(0,1fr))] items-center gap-1.5">
          {[5, 4, 3, 2, 1].map((impact) => (
            <React.Fragment key={impact}>
              <div className="pr-1.5 text-right text-[11px] font-semibold whitespace-nowrap text-[var(--text-muted)]">
                {IMPACT_META[impact].short}
              </div>
              {[1, 2, 3, 4, 5].map((likelihood) => {
                const count = grid[`${likelihood}-${impact}`] || 0;
                const isSelected = selectedCell?.likelihood === likelihood && selectedCell?.impact === impact;
                const tier = getRiskTier(likelihood, impact);
                const hasFindings = count > 0;
                const ratio = hasFindings ? count / maxCellCount : 0;
                const orbPx = hasFindings ? Math.round(24 + ratio * 10) : 10;

                return (
                  <div
                    key={`${likelihood}-${impact}`}
                    className="flex h-10 items-center justify-center rounded-[5px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]"
                  >
                    <button
                      type="button"
                      onMouseEnter={() => setHoveredCell({ likelihood, impact })}
                      onMouseLeave={() => setHoveredCell(null)}
                      onClick={() => onSelectCell(isSelected ? null : { likelihood, impact })}
                      aria-label={`${IMPACT_META[impact].title} impact, ${LIKELIHOOD_META[likelihood].title} likelihood: ${count} findings`}
                      className={cx(
                        "flex cursor-pointer items-center justify-center rounded-full border-0 transition-transform outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                        hasFindings ? "hover:scale-110" : "hover:scale-125",
                        isSelected && "scale-110 ring-2 ring-[var(--focus-ring)] ring-offset-2 ring-offset-[var(--bg-subtle)]",
                      )}
                      style={{
                        width: orbPx,
                        height: orbPx,
                        backgroundColor: tier.orb,
                        opacity: hasFindings ? 1 : 0.34,
                        color: "#ffffff",
                      }}
                    >
                      {hasFindings ? (
                        <span className="font-mono text-[11px] leading-none font-bold tabular-nums">{count}</span>
                      ) : null}
                    </button>
                  </div>
                );
              })}
            </React.Fragment>
          ))}

          <div className="pr-1.5 pt-1 text-right font-mono text-[10px] font-bold text-[var(--text-muted)] uppercase">
            Lik →
          </div>
          {[1, 2, 3, 4, 5].map((l) => (
            <div key={l} className="pt-1 text-center text-[11px] font-semibold text-[var(--text-muted)]">
              {LIKELIHOOD_META[l].short}
            </div>
          ))}
        </div>
      </div>

      {inspectCoord && inspectTier ? (
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded-[6px] border px-3 py-2 text-[12px] font-semibold"
          style={{
            backgroundColor: inspectTier.bg,
            borderColor: inspectTier.border,
            color: inspectTier.text,
          }}
        >
          <span>
            {inspectTier.name} · {IMPACT_META[inspectCoord.impact].short} × {LIKELIHOOD_META[inspectCoord.likelihood].short} ({inspectCount} finding{inspectCount === 1 ? "" : "s"})
          </span>
          {selectedCell ? (
            <button
              type="button"
              onClick={() => onSelectCell(null)}
              className="cursor-pointer border-0 bg-transparent p-0 font-bold underline"
              style={{ color: inspectTier.text }}
            >
              Reset
            </button>
          ) : null}
        </div>
      ) : tiersOpen ? (
        <div className="flex flex-wrap items-center gap-3 text-[11.5px] font-semibold">
          <span className="text-[var(--sev-crit-ink)]">● Extreme (16–25)</span>
          <span className="text-[var(--sev-high-ink)]">● High (10–15)</span>
          <span className="text-[var(--sev-med-ink)]">● Medium (5–9)</span>
          <span className="text-[var(--status-ok-ink)]">● Low (1–4)</span>
        </div>
      ) : (
        <div className="flex items-center justify-between text-[11.5px] text-[var(--text-muted)]">
          <span>Top-right = highest likelihood &amp; blast radius</span>
          <span className="font-mono">5×5 SLA Grid</span>
        </div>
      )}
    </section>
  );
}
