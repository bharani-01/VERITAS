import { useState, type CSSProperties } from "react";
import { cx } from "@/utils/cx";

export type FlowStage = {
  key: string;
  label: string;
  value: number;
  percent: number;
  color: string;
  active?: boolean;
};

export function PipelineFunnelChart({
  stages,
  onStageClick,
  emptyLabel = "No pipeline data yet.",
}: {
  stages: FlowStage[];
  onStageClick?: (key: string) => void;
  emptyLabel?: string;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const n = stages.length;
  const maxVal = Math.max(1, ...stages.map((s) => s.value));

  if (!n) {
    return (
      <div className="flex min-h-[164px] items-center justify-center rounded-[6px] border border-dashed border-[var(--border-subtle)] text-[12.5px] text-[var(--text-muted)]">
        {emptyLabel}
      </div>
    );
  }

  const W = 600;
  const H = 136;
  const midY = H / 2;
  const maxHalf = 44;
  const minHalf = 11;
  const gap = n > 1 ? 3 : 0;
  const colW = W / n;
  const halfHeights = stages.map((s) =>
    s.value <= 0 ? 7 : Math.max(minHalf, (s.value / maxVal) * maxHalf),
  );

  function buildStagePath(i: number, pad: number): string {
    const xStart = i * colW + (i > 0 ? gap / 2 : 0);
    const xEnd = (i + 1) * colW - (i < n - 1 ? gap / 2 : 0);
    const hA = halfHeights[i] + pad;
    const hB = (i < n - 1 ? halfHeights[i + 1] : halfHeights[i]) + pad;
    const xFlat = xStart + (xEnd - xStart) * (i < n - 1 ? 0.56 : 1);
    const ctrlX = (xFlat + xEnd) / 2;
    const topA = midY - hA;
    const topB = midY - hB;
    const botA = midY + hA;
    const botB = midY + hB;

    if (i >= n - 1) {
      return `M ${xStart} ${topA} L ${xEnd} ${topA} L ${xEnd} ${botA} L ${xStart} ${botA} Z`;
    }
    return [
      `M ${xStart} ${topA}`,
      `L ${xFlat} ${topA}`,
      `C ${ctrlX} ${topA}, ${ctrlX} ${topB}, ${xEnd} ${topB}`,
      `L ${xEnd} ${botB}`,
      `C ${ctrlX} ${botB}, ${ctrlX} ${botA}, ${xFlat} ${botA}`,
      `L ${xStart} ${botA}`,
      "Z",
    ].join(" ");
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="relative h-[136px] w-full select-none">
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="block size-full overflow-visible" aria-hidden="true">
          {stages.map((stage, i) => {
            const dimmed = hoveredIdx !== null && hoveredIdx !== i;
            return (
              <g key={stage.key} style={{ opacity: dimmed ? 0.35 : 1, transition: "opacity 150ms ease" }}>
                <path d={buildStagePath(i, 10)} fill={stage.color} fillOpacity={0.16} />
                <path d={buildStagePath(i, 0)} fill={stage.color} fillOpacity={0.94} />
              </g>
            );
          })}
        </svg>

        <div className="absolute inset-0 grid" style={{ gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))` }}>
          {stages.map((stage, i) => {
            const dimmed = hoveredIdx !== null && hoveredIdx !== i;
            return (
              <button
                key={stage.key}
                type="button"
                onMouseEnter={() => setHoveredIdx(i)}
                onMouseLeave={() => setHoveredIdx(null)}
                onClick={() => onStageClick?.(stage.key)}
                aria-label={`${stage.label}: ${stage.value} (${stage.percent}%)`}
                className={cx(
                  "flex h-full cursor-pointer items-center justify-center border-0 bg-transparent p-0 outline-none",
                  dimmed && "opacity-55",
                )}
              >
                <span
                  className={cx(
                    "rounded-[4px] border px-2 py-0.5 font-mono text-[11.5px] font-bold text-[var(--text-primary)] tabular-nums transition-transform",
                    stage.active
                      ? "scale-105 border-[var(--btn-primary-bg)] bg-[var(--bg-elevated)] ring-2 ring-[var(--focus-ring)]/30"
                      : "border-[var(--border-control)] bg-[var(--bg-elevated)]",
                  )}
                >
                  {stage.percent}%
                </span>
              </button>
            );
          })}
        </div>
      </div>

      <div
        className="grid grid-cols-2 gap-2 sm:[grid-template-columns:repeat(var(--funnel-cols),minmax(0,1fr))]"
        style={{ "--funnel-cols": Math.min(n, 5) } as CSSProperties}
      >
        {stages.map((stage, i) => {
          const dimmed = hoveredIdx !== null && hoveredIdx !== i;
          return (
            <button
              key={stage.key}
              type="button"
              onMouseEnter={() => setHoveredIdx(i)}
              onMouseLeave={() => setHoveredIdx(null)}
              onClick={() => onStageClick?.(stage.key)}
              className={cx(
                "flex min-w-0 cursor-pointer flex-col items-start gap-0.5 rounded-[6px] border px-2.5 py-2 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                stage.active
                  ? "border-[var(--btn-primary-bg)] bg-[var(--bg-active-row)]"
                  : "border-[var(--border-subtle)] bg-[var(--bg-subtle)] hover:border-[var(--border-control)]",
                dimmed && "opacity-60",
              )}
            >
              <span className="flex max-w-full items-center gap-1.5">
                <span className="size-2 shrink-0 rounded-[2px]" style={{ backgroundColor: stage.color }} />
                <span className="truncate text-[11.5px] font-medium text-[var(--text-muted)]">{stage.label}</span>
              </span>
              <span className="font-mono text-[14px] font-bold text-[var(--text-primary)] tabular-nums">
                {stage.value.toLocaleString()}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

export type LayerMeterItem = {
  id: string;
  label: string;
  value: number;
  displayValue?: string;
  color: string;
};

export function LayerDistributionBars({ items }: { items: LayerMeterItem[] }) {
  const maxVal = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="flex flex-col gap-2">
      {items.map((item) => {
        const pct = item.value <= 0 ? 0 : Math.max(6, Math.round((item.value / maxVal) * 100));
        return (
          <div key={item.id} className="grid grid-cols-[120px_1fr_44px] items-center gap-2.5">
            <span className="truncate text-[12.5px] font-semibold text-[var(--text-secondary)]">
              {item.label}
            </span>
            <div className="h-2.5 overflow-hidden rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]">
              <div
                className="h-full rounded-[2px] transition-[width] duration-300"
                style={{ width: `${pct}%`, backgroundColor: item.color }}
              />
            </div>
            <span className="text-right font-mono text-[12.5px] font-bold text-[var(--text-primary)] tabular-nums">
              {item.displayValue ?? item.value.toLocaleString()}
            </span>
          </div>
        );
      })}
    </div>
  );
}
