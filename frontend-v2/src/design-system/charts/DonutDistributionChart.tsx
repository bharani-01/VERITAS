import { useState } from "react";
import { cx } from "@/utils/cx";

export type DonutSegment = {
  key: string;
  label: string;
  value: number;
  color: string;
  active?: boolean;
};

export function DonutDistributionChart({
  segments,
  headline,
  centerLabel = "Total",
  onSegmentClick,
  emptyLabel = "No breakdown data yet.",
}: {
  segments: DonutSegment[];
  headline: string | number;
  centerLabel?: string;
  onSegmentClick?: (key: string) => void;
  emptyLabel?: string;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const total = segments.reduce((acc, s) => acc + s.value, 0);
  const nonZero = segments.filter((s) => s.value > 0);
  const activeSeg = hoveredIdx !== null ? segments[hoveredIdx] : null;
  const centerVal = activeSeg
    ? `${total > 0 ? Math.round((activeSeg.value / total) * 100) : 0}%`
    : typeof headline === "number"
      ? headline.toLocaleString()
      : headline;
  const centerSub = activeSeg ? activeSeg.label : centerLabel;

  const r = 64;
  const cxPos = 86;
  const cyPos = 86;
  const circumference = 2 * Math.PI * r;
  let accumulated = 0;

  if (!segments.length || total === 0) {
    return (
      <div className="flex min-h-[172px] items-center justify-center rounded-[6px] border border-dashed border-[var(--border-subtle)] text-[12.5px] text-[var(--text-muted)]">
        {emptyLabel}
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-[172px_minmax(0,1fr)]">
      <div className="relative mx-auto flex size-[172px] shrink-0 items-center justify-center">
        <svg viewBox="0 0 172 172" className="size-full -rotate-90 overflow-visible" aria-hidden="true">
          <circle
            cx={cxPos}
            cy={cyPos}
            r={r}
            fill="none"
            stroke="var(--chart-track)"
            strokeWidth={18}
          />
          {nonZero.map((seg) => {
            const origIdx = segments.indexOf(seg);
            const share = seg.value / total;
            const segLen = share * circumference;
            const gap = nonZero.length > 1 ? 5 : 0;
            const drawLen = Math.max(3, segLen - gap);
            const offset = -(accumulated + gap / 2);
            accumulated += segLen;
            const dimmed = hoveredIdx !== null && hoveredIdx !== origIdx;
            const active = hoveredIdx === origIdx || seg.active;
            return (
              <circle
                key={seg.key}
                cx={cxPos}
                cy={cyPos}
                r={r}
                fill="none"
                stroke={seg.color}
                strokeOpacity={dimmed ? 0.35 : 0.96}
                strokeWidth={active ? 21 : 18}
                strokeLinecap={nonZero.length === 1 ? "round" : "butt"}
                strokeDasharray={`${drawLen} ${circumference * 2}`}
                strokeDashoffset={offset}
                style={{
                  cursor: onSegmentClick ? "pointer" : "default",
                  transition: "stroke-opacity 150ms ease, stroke-width 150ms ease",
                }}
                onMouseEnter={() => setHoveredIdx(origIdx)}
                onMouseLeave={() => setHoveredIdx(null)}
                onClick={() => onSegmentClick?.(seg.key)}
              />
            );
          })}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-4 text-center">
          <span className="text-[22px] leading-tight font-bold text-[var(--text-primary)] tabular-nums">
            {centerVal}
          </span>
          <span className="mt-0.5 max-w-[104px] truncate text-[11.5px] font-semibold text-[var(--text-muted)]">
            {centerSub}
          </span>
        </div>
      </div>

      <div className="flex min-w-0 flex-col gap-1.5">
        {segments.slice(0, 6).map((seg, idx) => {
          const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
          const dimmed = hoveredIdx !== null && hoveredIdx !== idx;
          return (
            <button
              key={seg.key}
              type="button"
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx(null)}
              onClick={() => onSegmentClick?.(seg.key)}
              className={cx(
                "relative flex w-full cursor-pointer items-center justify-between gap-2.5 overflow-hidden rounded-[6px] border px-3 py-2 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                seg.active
                  ? "border-[var(--btn-primary-bg)] bg-[var(--bg-active-row)]"
                  : "border-[var(--border-subtle)] bg-[var(--bg-subtle)] hover:border-[var(--border-control)]",
                dimmed && "opacity-60",
              )}
            >
              <span className="flex min-w-0 items-center gap-2">
                <span className="size-2.5 shrink-0 rounded-[2px]" style={{ backgroundColor: seg.color }} />
                <span className="truncate text-[12.5px] font-semibold text-[var(--text-primary)]">
                  {seg.label}
                </span>
              </span>
              <span className="flex shrink-0 items-center gap-2 font-mono text-[12px] font-bold text-[var(--text-primary)] tabular-nums">
                <span className="text-[var(--text-muted)]">{pct}%</span>
                <span>{seg.value.toLocaleString()}</span>
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
