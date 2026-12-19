import { useId, useState } from "react";
import { cx } from "@/utils/cx";

export type GaugeSlice = {
  label: string;
  value: number;
  color: string;
};

export function HalfGaugeChart({
  centerValue,
  centerLabel,
  slices,
}: {
  centerValue: string;
  centerLabel: string;
  slices: GaugeSlice[];
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const maskId = useId();
  const total = slices.reduce((acc, s) => acc + s.value, 0);

  const r = 84;
  const cxPos = 110;
  const cyPos = 104;
  const circumference = Math.PI * r;
  const activeSlice = hoveredIdx !== null ? slices[hoveredIdx] : null;
  const activePct =
    activeSlice && total > 0 ? `${Math.round((activeSlice.value / total) * 100)}%` : centerValue;
  const activeSub = activeSlice ? `${activeSlice.label} (${activeSlice.value})` : centerLabel;

  let accumulated = 0;
  const nonZero = slices.filter((s) => s.value > 0);

  return (
    <div className="flex flex-col items-center justify-between gap-3">
      <div className="relative flex w-full max-w-[216px] items-center justify-center">
        <svg viewBox="0 0 220 120" className="w-full overflow-visible" aria-hidden="true">
          <defs>
            <mask id={maskId}>
              <path
                d={`M ${cxPos - r} ${cyPos} A ${r} ${r} 0 0 1 ${cxPos + r} ${cyPos}`}
                fill="none"
                stroke="white"
                strokeWidth={24}
                strokeLinecap="round"
              />
            </mask>
          </defs>
          <path
            d={`M ${cxPos - r} ${cyPos} A ${r} ${r} 0 0 1 ${cxPos + r} ${cyPos}`}
            fill="none"
            stroke="var(--chart-track)"
            strokeWidth={18}
            strokeLinecap="round"
          />
          {total > 0 ? (
            <g mask={`url(#${maskId})`}>
              {nonZero.map((slice, nzIdx) => {
                const origIdx = slices.indexOf(slice);
                const share = slice.value / total;
                const segLen = share * circumference;
                const gap = nonZero.length > 1 ? 4 : 0;
                const leftTrim = nzIdx === 0 ? 0 : gap / 2;
                const rightTrim = nzIdx === nonZero.length - 1 ? 0 : gap / 2;
                const drawLen = Math.max(2, segLen - leftTrim - rightTrim);
                const offset = -(accumulated + leftTrim);
                accumulated += segLen;
                const dimmed = hoveredIdx !== null && hoveredIdx !== origIdx;
                return (
                  <path
                    key={slice.label}
                    d={`M ${cxPos - r} ${cyPos} A ${r} ${r} 0 0 1 ${cxPos + r} ${cyPos}`}
                    fill="none"
                    stroke={slice.color}
                    strokeWidth={hoveredIdx === origIdx ? 22 : 18}
                    strokeLinecap={nonZero.length === 1 ? "round" : "butt"}
                    strokeDasharray={`${drawLen} ${circumference * 2}`}
                    strokeDashoffset={offset}
                    style={{
                      opacity: dimmed ? 0.45 : 1,
                      transition: "opacity 150ms ease, stroke-width 150ms ease",
                      cursor: "pointer",
                    }}
                    onMouseEnter={() => setHoveredIdx(origIdx)}
                    onMouseLeave={() => setHoveredIdx(null)}
                  />
                );
              })}
            </g>
          ) : null}
        </svg>
        <div className="pointer-events-none absolute inset-x-0 bottom-1.5 flex flex-col items-center">
          <span className="text-[22px] leading-tight font-bold text-[var(--text-primary)] tabular-nums">
            {activePct}
          </span>
          <span className="max-w-[130px] truncate text-[11.5px] font-semibold text-[var(--text-muted)]">
            {activeSub}
          </span>
        </div>
      </div>

      <div className="grid w-full grid-cols-2 gap-1.5">
        {slices.map((slice, idx) => (
          <div
            key={slice.label}
            onMouseEnter={() => setHoveredIdx(idx)}
            onMouseLeave={() => setHoveredIdx(null)}
            className={cx(
              "flex items-center justify-between gap-2 rounded-[5px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-2.5 py-1.5 text-[12px] transition-opacity",
              hoveredIdx !== null && hoveredIdx !== idx && "opacity-55",
            )}
          >
            <span className="flex min-w-0 items-center gap-1.5">
              <span className="size-2 shrink-0 rounded-[2px]" style={{ backgroundColor: slice.color }} />
              <span className="truncate font-medium text-[var(--text-secondary)]">{slice.label}</span>
            </span>
            <strong className="font-mono text-[12px] font-bold text-[var(--text-primary)] tabular-nums">
              {slice.value.toLocaleString()}
            </strong>
          </div>
        ))}
      </div>
    </div>
  );
}
