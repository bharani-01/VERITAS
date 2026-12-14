import { useId, useState, type CSSProperties, type ComponentType, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { RiArrowRightSLine, RiSearchLine, RiCloseLine } from "@remixicon/react";
import { useCountUp } from "@/hooks/use-count-up";
import { cx } from "@/utils/cx";
import { Chip, type ChipColor } from "./Chip";

export type IconComponent = ComponentType<{
  className?: string;
  "aria-hidden"?: boolean | "true" | "false";
}>;

export type BreadcrumbItem = {
  label: string;
  to?: string;
  avatarText?: string;
  icon?: IconComponent;
};

export function BuiPageHeader({
  breadcrumbs,
  leading,
  title,
  subtitle,
  actions,
  onOpenMobileNav: _onOpenMobileNav,
  className,
}: {
  breadcrumbs?: BreadcrumbItem[];
  leading?: ReactNode;
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  onOpenMobileNav?: () => void;
  className?: string;
}) {
  return (
    <header className={cx("flex w-full flex-col gap-3.5 pb-1.5", className)}>
      {breadcrumbs && breadcrumbs.length > 0 && (
        <nav aria-label="Breadcrumb" className="flex w-full items-center overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
          <ol className="flex items-center gap-1.5 px-0.5">
            {breadcrumbs.map((item, idx) => {
              const isLast = idx === breadcrumbs.length - 1;
              const Icon = item.icon;
              return (
                <li key={`${item.label}-${idx}`} className="flex items-center gap-1.5">
                  {idx > 0 && <RiArrowRightSLine className="size-3.5 shrink-0 text-text-tertiary rtl:rotate-180" aria-hidden />}
                  {item.to && !isLast ? (
                    <Link
                      to={item.to}
                      className="flex items-center gap-1 rounded-md px-1 py-0.5 text-body-2-medium whitespace-nowrap text-text-tertiary no-underline transition-colors duration-150 hover:bg-background-primary-hover hover:text-text-secondary"
                    >
                      {Icon && <Icon className="size-3.5 shrink-0" aria-hidden />}
                      <span>{item.label}</span>
                    </Link>
                  ) : (
                    <span
                      className={cx(
                        "flex items-center gap-1 text-body-2-medium whitespace-nowrap",
                        isLast ? "text-text-secondary" : "text-text-tertiary",
                      )}
                    >
                      {Icon && <Icon className="size-3.5 shrink-0" aria-hidden />}
                      <span>{item.label}</span>
                    </span>
                  )}
                </li>
              );
            })}
          </ol>
        </nav>
      )}
      <div className="flex w-full flex-wrap items-center justify-between gap-4">
        <div className="flex min-w-0 items-center gap-3.5 sm:gap-4">
          {leading}
          <div className="flex min-w-0 flex-col gap-2">
            <h1 className="m-0 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[1.625rem] leading-[1.18] font-semibold tracking-[-0.025em] text-text-primary sm:text-[1.875rem]">
              {title}
            </h1>
            {subtitle && (
              <p className="m-0 text-[0.875rem] leading-[1.45] text-text-secondary">{subtitle}</p>
            )}
          </div>
        </div>
        {actions && <div className="flex flex-wrap items-center justify-end gap-2">{actions}</div>}
      </div>
    </header>
  );
}

export type BuiStatItem = {
  label: string;
  value: number | string;
  delta?: string;
  deltaColor?: ChipColor;
  icon: IconComponent;
  to?: string;
  subtitle?: string;
};

function BuiStatCard({ item }: { item: BuiStatItem }) {
  const numeric = typeof item.value === "number" ? item.value : null;
  const animated = useCountUp(numeric ?? 0);
  const Icon = item.icon;
  const content = (
    <section
      className={cx(
        "group flex min-h-[86px] min-w-0 flex-col items-start justify-between gap-2 rounded-xl border border-separator-border bg-background-secondary-default p-3.5 transition-all duration-150",
        item.to && "hover:-translate-y-px hover:border-border-button-hover hover:bg-background-secondary-hover/55 hover:shadow-xs",
      )}
    >
      <div className="flex w-full items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex size-6.5 shrink-0 items-center justify-center rounded-lg border border-separator-border/80 bg-stat-card-icon-background shadow-2xs">
            <Icon className="size-3.5 shrink-0 text-accent-600 dark:text-accent-400" aria-hidden />
          </span>
          <p className="m-0 truncate text-body-medium text-text-secondary">{item.label}</p>
        </div>
        {item.subtitle ? (
          <span className="truncate text-caption-1-medium text-text-tertiary">{item.subtitle}</span>
        ) : item.to ? (
          <RiArrowRightSLine
            className="size-3.5 shrink-0 text-text-tertiary transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-text-primary"
            aria-hidden
          />
        ) : null}
      </div>
      <div className="flex w-full flex-wrap items-baseline justify-between gap-2">
        <p className="m-0 text-[1.45rem] leading-[1.85rem] font-semibold tracking-[-0.02em] whitespace-nowrap text-text-primary tabular-nums">
          {numeric !== null ? animated.toLocaleString() : item.value}
        </p>
        {item.delta && (
          <Chip variant="bold" color={item.deltaColor ?? "neutral"}>
            {item.delta}
          </Chip>
        )}
      </div>
    </section>
  );
  if (item.to) {
    return (
      <Link to={item.to} className="block no-underline">
        {content}
      </Link>
    );
  }
  return content;
}

export function BuiStatRow({ items, className }: { items: BuiStatItem[]; className?: string }) {
  return (
    <section
      aria-label="Key metrics"
      className={cx("grid w-full grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4", className)}
    >
      {items.map((item) => (
        <BuiStatCard key={item.label} item={item} />
      ))}
    </section>
  );
}

export type FunnelStage = {
  label: string;
  value: number;
  displayValue?: string;
  color: string;
};

export type FlowFunnelStage = {
  key: string;
  label: string;
  value: number;
  percent: number;
  color: string;
  active?: boolean;
};

export function BuiFlowFunnelCard({
  title,
  headline,
  delta,
  deltaColor = "lime",
  controls,
  stages,
  onStageClick,
  footer,
  emptyLabel = "No distribution data yet",
  className,
}: {
  title: string;
  headline: string | number;
  delta?: string;
  deltaColor?: ChipColor;
  controls?: ReactNode;
  stages: FlowFunnelStage[];
  onStageClick?: (key: string) => void;
  footer?: ReactNode;
  emptyLabel?: string;
  className?: string;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const n = stages.length;
  const maxVal = Math.max(1, ...stages.map((s) => s.value));
  const hovered = hoveredIdx !== null ? stages[hoveredIdx] : null;
  const shownHeadline = hovered ? hovered.value.toLocaleString() : typeof headline === "number" ? headline.toLocaleString() : headline;
  const shownDelta = hovered ? `${hovered.label} · ${hovered.percent}%` : delta;
  const shownDeltaColor: ChipColor = hovered ? "neutral" : deltaColor;

  const W = 600;
  const H = 144;
  const midY = H / 2;
  const maxHalf = 46;
  const minHalf = 11;
  const gap = n > 1 ? 3 : 0;
  const colW = n > 0 ? W / n : W;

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
    <section
      className={cx(
        "flex h-full w-full min-w-0 flex-col justify-between gap-3 rounded-xl border border-separator-border bg-background-secondary-default px-4 pt-3.5 pb-3",
        className,
      )}
    >
      <div className="flex w-full flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-headline-semibold text-text-primary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-[1.375rem] leading-[1.75rem] font-semibold tracking-[-0.015em] whitespace-nowrap text-text-primary tabular-nums">
              {shownHeadline}
            </p>
            {shownDelta && (
              <Chip variant="bold" color={shownDeltaColor}>
                {shownDelta}
              </Chip>
            )}
          </div>
        </div>
        {controls && <div className="flex shrink-0 items-center gap-1.5">{controls}</div>}
      </div>

      {!n ? (
        <div className="flex min-h-[144px] flex-1 items-center justify-center rounded-lg border border-dashed border-separator-border text-body-2-regular text-text-tertiary">
          {emptyLabel}
        </div>
      ) : (
        <>
          {/* Curved Flow Funnel Ribbon + Overlaid Pill Badges */}
          <div className="relative h-[144px] w-full select-none">
            <svg
              viewBox={`0 0 ${W} ${H}`}
              preserveAspectRatio="none"
              className="block size-full overflow-visible"
              aria-hidden="true"
            >
              {stages.map((stage, i) => {
                const dimmed = hoveredIdx !== null && hoveredIdx !== i;
                return (
                  <g
                    key={stage.key}
                    style={{
                      opacity: dimmed ? 0.35 : 1,
                      transition: "opacity 160ms ease",
                    }}
                  >
                    <path d={buildStagePath(i, 12)} fill={stage.color} fillOpacity={0.16} />
                    <path d={buildStagePath(i, 6)} fill={stage.color} fillOpacity={0.32} />
                    <path d={buildStagePath(i, 0)} fill={stage.color} fillOpacity={0.96} />
                  </g>
                );
              })}
            </svg>

            {/* Interactive Columns with Sharp Unstretched Percentage Pills */}
            <div
              className="absolute inset-0 grid"
              style={{ gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))` }}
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
                    aria-label={`${stage.label}: ${stage.value} (${stage.percent}%)`}
                    className={cx(
                      "flex h-full cursor-pointer items-center justify-center border-0 bg-transparent p-0 outline-none transition-opacity duration-150",
                      dimmed && "opacity-50",
                    )}
                  >
                    <span
                      className={cx(
                        "rounded-full border px-2 py-0.5 text-caption-1-semibold text-text-primary shadow-xs tabular-nums transition-transform duration-150",
                        stage.active
                          ? "scale-105 border-accent-500 bg-background-primary-default ring-2 ring-accent-500/25"
                          : "border-separator-border/60 bg-background-primary-default",
                      )}
                    >
                      {stage.percent}%
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Clickable Footer Stage Tiles */}
          <div
            className="grid grid-cols-2 gap-2 sm:[grid-template-columns:repeat(var(--funnel-tiles),minmax(0,1fr))]"
            style={{ "--funnel-tiles": Math.min(n, 5) } as CSSProperties}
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
                    "flex min-w-0 cursor-pointer flex-col items-start gap-0.5 rounded-xl border px-2.5 py-2 text-left transition-all duration-150 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                    stage.active
                      ? "border-accent-500 bg-background-primary-default shadow-xs"
                      : "border-transparent bg-background-inner-default hover:border-separator-border",
                    dimmed && "opacity-50",
                  )}
                >
                  <div className="flex min-w-0 max-w-full items-center gap-1.5">
                    <span
                      className="size-2.5 shrink-0 rounded-[4px]"
                      style={{ backgroundColor: stage.color }}
                    />
                    <span className="truncate text-body-2-regular text-text-secondary">{stage.label}</span>
                  </div>
                  <span className="text-body-medium font-semibold whitespace-nowrap text-text-primary tabular-nums">
                    {stage.value.toLocaleString()}
                  </span>
                </button>
              );
            })}
          </div>
        </>
      )}

      {footer ? <div className="border-t border-separator-border pt-2.5">{footer}</div> : null}
    </section>
  );
}

export type RingSegment = {
  key: string;
  label: string;
  value: number;
  color: string;
  active?: boolean;
};

export function BuiRingChartCard({
  title,
  headline,
  delta,
  deltaColor = "neutral",
  centerLabel = "Total",
  controls,
  segments,
  onSegmentClick,
  footer,
  emptyLabel = "No breakdown data yet",
  className,
}: {
  title: string;
  headline: string | number;
  delta?: string;
  deltaColor?: ChipColor;
  centerLabel?: string;
  controls?: ReactNode;
  segments: RingSegment[];
  onSegmentClick?: (key: string) => void;
  footer?: ReactNode;
  emptyLabel?: string;
  className?: string;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const total = segments.reduce((acc, s) => acc + s.value, 0);
  const nonZero = segments.filter((s) => s.value > 0);
  const activeSeg = hoveredIdx !== null ? segments[hoveredIdx] : null;
  const activeCenterVal = activeSeg
    ? `${total > 0 ? Math.round((activeSeg.value / total) * 100) : 0}%`
    : typeof headline === "number"
      ? headline.toLocaleString()
      : headline;
  const activeCenterSub = activeSeg ? activeSeg.label : centerLabel;

  const r = 64;
  const cxPos = 86;
  const cyPos = 86;
  const circumference = 2 * Math.PI * r;
  let accumulated = 0;

  return (
    <section
      className={cx(
        "flex h-full w-full min-w-0 flex-col justify-between gap-3 rounded-xl border border-separator-border bg-background-secondary-default px-4 pt-3.5 pb-3",
        className,
      )}
    >
      <div className="flex w-full flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-headline-semibold text-text-primary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-[1.375rem] leading-[1.75rem] font-semibold tracking-[-0.015em] whitespace-nowrap text-text-primary tabular-nums">
              {activeSeg ? activeSeg.value.toLocaleString() : typeof headline === "number" ? headline.toLocaleString() : headline}
            </p>
            {(activeSeg || delta) && (
              <Chip variant="bold" color={activeSeg ? "neutral" : deltaColor}>
                {activeSeg
                  ? `${activeSeg.label} · ${total > 0 ? Math.round((activeSeg.value / total) * 100) : 0}%`
                  : delta}
              </Chip>
            )}
          </div>
        </div>
        {controls && <div className="flex shrink-0 items-center gap-1.5">{controls}</div>}
      </div>

      {!segments.length || total === 0 ? (
        <div className="flex min-h-[164px] flex-1 items-center justify-center rounded-lg border border-dashed border-separator-border text-body-2-regular text-text-tertiary">
          {emptyLabel}
        </div>
      ) : (
        <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-[172px_minmax(0,1fr)]">
          {/* Luminous SVG Full Donut Ring */}
          <div className="relative mx-auto flex size-[172px] shrink-0 items-center justify-center">
            <svg viewBox="0 0 172 172" className="size-full -rotate-90 overflow-visible" aria-hidden="true">
              <circle
                cx={cxPos}
                cy={cyPos}
                r={r}
                fill="none"
                stroke="var(--color-chart-track)"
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
                  <g key={seg.key}>
                    <circle
                      cx={cxPos}
                      cy={cyPos}
                      r={r}
                      fill="none"
                      stroke={seg.color}
                      strokeOpacity={dimmed ? 0.08 : 0.22}
                      strokeWidth={26}
                      strokeLinecap={nonZero.length === 1 ? "round" : "butt"}
                      strokeDasharray={`${drawLen} ${circumference * 2}`}
                      strokeDashoffset={offset}
                      style={{ transition: "stroke-opacity 160ms ease" }}
                    />
                    <circle
                      cx={cxPos}
                      cy={cyPos}
                      r={r}
                      fill="none"
                      stroke={seg.color}
                      strokeOpacity={dimmed ? 0.52 : 0.96}
                      strokeWidth={active ? 20 : 17}
                      strokeLinecap={nonZero.length === 1 ? "round" : "butt"}
                      strokeDasharray={`${drawLen} ${circumference * 2}`}
                      strokeDashoffset={offset}
                      style={{
                        cursor: onSegmentClick ? "pointer" : "default",
                        transition: "stroke-opacity 160ms ease, stroke-width 160ms ease",
                      }}
                      onMouseEnter={() => setHoveredIdx(origIdx)}
                      onMouseLeave={() => setHoveredIdx(null)}
                      onClick={() => onSegmentClick?.(seg.key)}
                    />
                  </g>
                );
              })}
            </svg>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-4 text-center">
              <span className="animate-number-fade text-[1.45rem] leading-tight font-semibold tracking-[-0.02em] text-text-primary tabular-nums">
                {activeCenterVal}
              </span>
              <span className="mt-0.5 max-w-[100px] truncate text-caption-1-medium text-text-tertiary">
                {activeCenterSub}
              </span>
            </div>
          </div>

          {/* Interactive Capsule Legend List */}
          <div className="flex min-w-0 flex-col gap-1.5">
            {segments.slice(0, 5).map((seg, idx) => {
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
                    "relative flex w-full cursor-pointer items-center justify-between gap-2.5 overflow-hidden rounded-xl border px-3 py-2 text-left transition-all duration-150 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                    seg.active
                      ? "border-accent-500 bg-background-primary-default shadow-xs"
                      : "border-transparent bg-background-inner-default hover:border-separator-border",
                    dimmed && "opacity-60",
                  )}
                >
                  <div
                    className="pointer-events-none absolute inset-y-0 start-0 opacity-12 transition-[width] duration-300"
                    style={{ width: `${Math.max(seg.value > 0 ? 6 : 0, pct)}%`, backgroundColor: seg.color }}
                  />
                  <span className="relative flex min-w-0 items-center gap-2">
                    <span className="size-2.5 shrink-0 rounded-[4px]" style={{ backgroundColor: seg.color }} />
                    <span className="truncate text-body-2-medium text-text-primary">{seg.label}</span>
                  </span>
                  <span className="relative flex shrink-0 items-center gap-2 text-body-2-semibold text-text-primary tabular-nums">
                    <span className="text-caption-1-medium text-text-tertiary">{pct}%</span>
                    <span>{seg.value.toLocaleString()}</span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {footer ? <div className="border-t border-separator-border pt-2.5">{footer}</div> : null}
    </section>
  );
}

export function BuiFunnelCard({
  title,
  headline,
  delta,
  deltaColor = "lime",
  periodLabel,
  stages,
  emptyLabel: _emptyLabel = "No pipeline data yet",
  className,
}: {
  title: string;
  headline: string | number;
  delta?: string;
  deltaColor?: ChipColor;
  periodLabel?: string;
  stages: FunnelStage[];
  emptyLabel?: string;
  className?: string;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const maxVal = Math.max(1, ...stages.map((s) => s.value));
  const totalVal = stages.reduce((acc, s) => acc + s.value, 0);

  return (
    <section
      className={cx(
        "flex h-full w-full min-w-0 flex-col justify-between gap-2 rounded-xl border border-separator-border bg-background-secondary-default p-3.5",
        className,
      )}
    >
      <div className="flex w-full items-start justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-headline-semibold text-text-primary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-[1.375rem] leading-[1.75rem] font-semibold tracking-[-0.015em] whitespace-nowrap text-text-primary tabular-nums">
              {typeof headline === "number" ? headline.toLocaleString() : headline}
            </p>
            {delta && (
              <Chip variant="bold" color={deltaColor}>
                {delta}
              </Chip>
            )}
          </div>
        </div>
        {periodLabel && (
          <span className="inline-flex h-7 shrink-0 items-center rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-caption-1-medium whitespace-nowrap text-text-secondary shadow-xs">
            {periodLabel}
          </span>
        )}
      </div>

      {/* Horizontal labeled funnel rows */}
      <div className="flex flex-1 flex-col justify-center gap-1.5 py-0.5">
        {totalVal === 0 && stages.every((s) => s.value === 0) ? (
          <div className="flex flex-col gap-2">
            {stages.map((stage) => (
              <div key={stage.label} className="flex items-center gap-2.5">
                <span className="size-2.5 shrink-0 rounded-full" style={{ backgroundColor: stage.color }} />
                <span className="w-24 shrink-0 truncate text-body-2-medium text-text-secondary">{stage.label}</span>
                <div className="h-3 flex-1 rounded-full bg-background-tertiary-default/45" />
                <span className="w-8 shrink-0 text-end text-body-2-semibold text-text-tertiary tabular-nums">0</span>
              </div>
            ))}
          </div>
        ) : (
          stages.map((stage, idx) => {
            const pct = stage.value === 0 ? 0 : Math.max(8, Math.round((stage.value / maxVal) * 100));
            const dimmed = hoveredIdx !== null && hoveredIdx !== idx;
            return (
              <div
                key={stage.label}
                onMouseEnter={() => setHoveredIdx(idx)}
                onMouseLeave={() => setHoveredIdx(null)}
                className={cx(
                  "flex items-center gap-2.5 transition-opacity duration-150",
                  dimmed && "opacity-45",
                )}
              >
                <span className="size-2.5 shrink-0 rounded-full" style={{ backgroundColor: stage.color }} />
                <span className="w-24 shrink-0 truncate text-body-2-medium text-text-secondary">{stage.label}</span>
                <div className="relative h-3.5 flex-1 overflow-hidden rounded-full bg-background-tertiary-default/65">
                  {pct > 0 && (
                    <div
                      className="h-full rounded-full transition-[width] duration-500 ease-out"
                      style={{ width: `${pct}%`, backgroundColor: stage.color }}
                    />
                  )}
                </div>
                <span className="w-9 shrink-0 text-end text-body-2-semibold text-text-primary tabular-nums">
                  {stage.displayValue ?? stage.value.toLocaleString()}
                </span>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}

export type GaugeSlice = {
  label: string;
  value: number;
  color: string;
};

export function BuiHalfGaugeCard({
  title,
  headline,
  delta,
  deltaColor = "neutral",
  periodLabel,
  centerValue,
  centerLabel,
  slices,
  className,
}: {
  title: string;
  headline: string | number;
  delta?: string;
  deltaColor?: ChipColor;
  periodLabel?: string;
  centerValue: string;
  centerLabel: string;
  slices: GaugeSlice[];
  className?: string;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const maskId = useId();
  const total = slices.reduce((acc, s) => acc + s.value, 0);

  // Build SVG semi-circle arc segments (radius = 84, center = (110, 102))
  const r = 84;
  const cxPos = 110;
  const cyPos = 102;
  const circumference = Math.PI * r;
  const activeSlice = hoveredIdx !== null ? slices[hoveredIdx] : null;
  const activePct =
    activeSlice && total > 0 ? `${Math.round((activeSlice.value / total) * 100)}%` : centerValue;
  const activeSub = activeSlice ? activeSlice.label : centerLabel;

  let accumulated = 0;
  const nonZero = slices.filter((s) => s.value > 0);

  return (
    <section
      className={cx(
        "flex h-full w-full min-w-0 flex-col justify-between gap-2 rounded-xl border border-separator-border bg-background-secondary-default p-3.5",
        className,
      )}
    >
      <div className="flex w-full items-start justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-headline-semibold text-text-primary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-[1.375rem] leading-[1.75rem] font-semibold tracking-[-0.015em] whitespace-nowrap text-text-primary tabular-nums">
              {typeof headline === "number" ? headline.toLocaleString() : headline}
            </p>
            {delta && (
              <Chip variant="bold" color={deltaColor}>
                {delta}
              </Chip>
            )}
          </div>
        </div>
        {periodLabel && (
          <span className="inline-flex h-7 shrink-0 items-center rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-caption-1-medium whitespace-nowrap text-text-secondary shadow-xs">
            {periodLabel}
          </span>
        )}
      </div>

      <div className="relative flex w-full flex-1 items-center justify-center py-0.5">
        <svg viewBox="0 0 220 116" className="w-full max-w-[168px] overflow-visible" aria-hidden="true">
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
          {/* Background track arc */}
          <path
            d={`M ${cxPos - r} ${cyPos} A ${r} ${r} 0 0 1 ${cxPos + r} ${cyPos}`}
            fill="none"
            stroke="var(--color-chart-track)"
            strokeWidth={18}
            strokeLinecap="round"
          />
          {total > 0 && (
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
                    strokeWidth={hoveredIdx === origIdx ? 21 : 18}
                    strokeLinecap={nonZero.length === 1 ? "round" : "butt"}
                    strokeDasharray={`${drawLen} ${circumference * 2}`}
                    strokeDashoffset={offset}
                    style={{
                      opacity: dimmed ? 0.5 : 1,
                      transition: "opacity 160ms ease, stroke-width 160ms ease",
                      cursor: "pointer",
                    }}
                    onMouseEnter={() => setHoveredIdx(origIdx)}
                    onMouseLeave={() => setHoveredIdx(null)}
                  />
                );
              })}
            </g>
          )}
        </svg>
        <div className="pointer-events-none absolute inset-x-0 bottom-2.5 flex flex-col items-center justify-end">
          <span className="animate-number-fade text-title-1-semibold text-text-primary tabular-nums">
            {activePct}
          </span>
          <span className="-mt-0.5 max-w-[120px] truncate text-caption-1-medium text-text-tertiary">
            {activeSub}
          </span>
        </div>
      </div>

      <div className="flex w-full flex-wrap items-center justify-center gap-x-3 gap-y-1">
        {slices.map((slice, idx) => (
          <div
            key={slice.label}
            onMouseEnter={() => setHoveredIdx(idx)}
            onMouseLeave={() => setHoveredIdx(null)}
            className={cx(
              "flex cursor-default items-center gap-1.5 transition-opacity duration-150",
              hoveredIdx !== null && hoveredIdx !== idx && "opacity-45",
            )}
          >
            <span className="size-2.5 shrink-0 rounded-[3px]" style={{ backgroundColor: slice.color }} />
            <span className="text-body-2-regular whitespace-nowrap text-text-secondary">{slice.label}</span>
            <span className="text-body-2-medium whitespace-nowrap text-text-primary tabular-nums">
              {slice.value.toLocaleString()}
            </span>
          </div>
        ))}
      </div>
    </section>
  );
}

export type TabbedProgressTab = {
  key: string;
  label: string;
  metricHeader?: string;
  rows: {
    id: string;
    label: string;
    value: number;
    displayValue: string;
    percent: number;
    icon?: IconComponent;
    tint?: string;
    to?: string;
  }[];
};

export function BuiTabbedProgressCard({
  tabs,
  defaultTab,
  emptyLabel = "No activity recorded yet.",
  footer,
  className,
}: {
  tabs: TabbedProgressTab[];
  defaultTab?: string;
  emptyLabel?: string;
  footer?: ReactNode;
  className?: string;
}) {
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const active = tabs.find((t) => t.key === (selectedKey ?? defaultTab)) ?? tabs[0];
  if (!active) return null;

  return (
    <section
      className={cx(
        "flex h-full w-full min-w-0 flex-col gap-2 rounded-xl border border-separator-border bg-background-secondary-default px-3.5 pt-1 pb-3",
        className,
      )}
    >
      <div className="-mx-3.5 flex items-end justify-between gap-2 border-b border-separator-border px-3.5">
        <div role="tablist" className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
          {tabs.map((tab) => {
            const selected = tab.key === active.key;
            return (
              <button
                key={tab.key}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setSelectedKey(tab.key)}
                className={cx(
                  "relative inline-flex shrink-0 cursor-pointer items-center border-b-2 px-2 py-2 whitespace-nowrap outline-none transition-colors duration-150",
                  selected
                    ? "border-accent-600 text-body-2-semibold text-accent-600"
                    : "border-transparent text-body-2-regular text-text-primary hover:text-accent-600",
                )}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
        {active.metricHeader && (
          <span className="shrink-0 pb-2 text-caption-1-medium tracking-[0.06em] text-text-tertiary uppercase">
            {active.metricHeader}
          </span>
        )}
      </div>

      <div className="flex flex-1 flex-col gap-1 pt-0.5">
        {active.rows.length === 0 ? (
          <div className="flex flex-1 items-center justify-center py-6 text-body-2-regular text-text-tertiary">
            {emptyLabel}
          </div>
        ) : (
          active.rows.slice(0, 6).map((row) => {
            const Icon = row.icon;
            const inner = (
              <div className="relative flex h-7 items-center justify-between gap-2.5 overflow-hidden rounded-md px-2 transition-colors hover:bg-background-primary-hover/60">
                <div
                  className="pointer-events-none absolute inset-y-0 start-0 rounded-md transition-[width] duration-500 ease-out"
                  style={{
                    width: `${Math.min(100, Math.max(4, row.percent))}%`,
                    backgroundColor: row.tint ?? "var(--color-accent-100)",
                    opacity: 0.72,
                  }}
                />
                <span className="relative flex min-w-0 items-center gap-2">
                  {Icon && (
                    <span className="flex size-3.5 shrink-0 items-center justify-center">
                      <Icon className="size-3.5 text-text-secondary" aria-hidden />
                    </span>
                  )}
                  <span className="truncate text-body-2-regular text-text-primary">{row.label}</span>
                </span>
                <span className="relative shrink-0 text-body-2-medium text-text-primary tabular-nums">
                  {row.displayValue}
                </span>
              </div>
            );
            return row.to ? (
              <Link key={row.id} to={row.to} className="block no-underline">
                {inner}
              </Link>
            ) : (
              <div key={row.id}>{inner}</div>
            );
          })
        )}
      </div>
      {footer && <div className="mt-auto border-t border-separator-border/70 pt-2">{footer}</div>}
    </section>
  );
}

export type ChartSummaryTile = {
  label: string;
  value: string | number;
  color: string;
};

export function BuiChartCard({
  title,
  headline,
  delta,
  deltaColor = "neutral",
  controls,
  children,
  tiles,
  className,
}: {
  title: string;
  headline: string | number;
  delta?: string;
  deltaColor?: ChipColor;
  controls?: ReactNode;
  children: ReactNode;
  tiles?: ChartSummaryTile[];
  className?: string;
}) {
  return (
    <section
      className={cx(
        "flex h-full w-full min-w-0 flex-col justify-between gap-2.5 rounded-xl border border-separator-border bg-background-secondary-default px-4 pt-3.5 pb-3",
        className,
      )}
    >
      <div className="flex w-full flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-headline-semibold text-text-primary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-[1.375rem] leading-[1.75rem] font-semibold tracking-[-0.015em] whitespace-nowrap text-text-primary tabular-nums">
              {typeof headline === "number" ? headline.toLocaleString() : headline}
            </p>
            {delta && (
              <Chip variant="bold" color={deltaColor}>
                {delta}
              </Chip>
            )}
          </div>
        </div>
        {controls && <div className="flex flex-wrap items-center gap-2">{controls}</div>}
      </div>

      <div className="min-h-0 w-full">{children}</div>

      {tiles && tiles.length > 0 && (
        <div
          className={cx(
            "-mx-0.5 -mb-0.5 grid gap-1.5",
            tiles.length === 2 ? "grid-cols-1 sm:grid-cols-2" : "grid-cols-1 sm:grid-cols-3",
          )}
        >
          {tiles.map((tile) => (
            <div
              key={tile.label}
              className="flex min-w-0 flex-col items-start gap-px rounded-lg border border-separator-border/70 bg-background-inner-default px-2.5 py-1.5 shadow-xs"
            >
              <div className="flex min-w-0 max-w-full items-center gap-1.5">
                <span className="size-2.5 shrink-0 rounded-[3px]" style={{ backgroundColor: tile.color }} />
                <span className="truncate text-body-2-regular text-text-secondary">{tile.label}</span>
              </div>
              <span className="text-body-medium whitespace-nowrap text-text-primary tabular-nums">
                {typeof tile.value === "number" ? tile.value.toLocaleString() : tile.value}
              </span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export function BuiSearchPill({
  value,
  onChange,
  placeholder = "Search…",
  ariaLabel,
  className,
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <div
      className={cx(
        "relative flex h-8 min-w-[168px] items-center gap-2 rounded-full bg-background-secondary-default px-2.5 text-foreground-icon-tertiary ring-1 ring-transparent transition-all focus-within:bg-background-primary-default focus-within:ring-2 focus-within:ring-border-focus-ring",
        className,
      )}
    >
      <RiSearchLine className="size-4 shrink-0 text-foreground-icon-secondary" aria-hidden />
      <input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel ?? placeholder}
        className="min-w-0 flex-1 border-0 bg-transparent p-0 font-sans text-body-medium text-text-primary outline-none placeholder:text-text-tertiary"
      />
      {value && (
        <button
          type="button"
          onClick={() => onChange("")}
          aria-label="Clear search"
          className="inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded-full bg-background-tertiary-hover text-foreground-icon-secondary hover:text-text-primary"
        >
          <RiCloseLine className="size-3" aria-hidden />
        </button>
      )}
    </div>
  );
}

export function BuiTableCard({
  kicker = "Total results",
  totalLabel,
  controls,
  children,
  footer,
  className,
}: {
  kicker?: string;
  totalLabel: string;
  controls?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cx(
        "flex w-full flex-col rounded-xl border border-border-table bg-background-primary-default pt-1.5 pb-2",
        className,
      )}
    >
      <div className="flex w-full flex-col items-start gap-2 px-3 py-1 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-col justify-center">
          <p className="m-0 text-caption-1-medium whitespace-nowrap text-text-tertiary">{kicker}</p>
          <p className="m-0 text-body-medium whitespace-nowrap text-text-primary">{totalLabel}</p>
        </div>
        {controls && (
          <div className="flex w-full flex-wrap items-center justify-start gap-2 sm:w-auto sm:justify-end">
            {controls}
          </div>
        )}
      </div>
      <div className="mt-1.5 w-full overflow-x-auto">{children}</div>
      {footer && <div className="px-3 pt-2">{footer}</div>}
    </section>
  );
}
