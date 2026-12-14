import { useState, type ComponentType, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { RiArrowRightSLine, RiMenuLine, RiSearchLine, RiCloseLine } from "@remixicon/react";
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
  title,
  subtitle,
  actions,
  onOpenMobileNav,
  className,
}: {
  breadcrumbs?: BreadcrumbItem[];
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  onOpenMobileNav?: () => void;
  className?: string;
}) {
  return (
    <header className={cx("flex w-full flex-col gap-2 pb-4", className)}>
      {breadcrumbs && breadcrumbs.length > 0 && (
        <nav aria-label="Breadcrumb" className="flex w-full items-center overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
          <ol className="flex items-center gap-2 px-1">
            {breadcrumbs.map((item, idx) => {
              const isLast = idx === breadcrumbs.length - 1;
              const Icon = item.icon;
              return (
                <li key={`${item.label}-${idx}`} className="flex items-center gap-2">
                  {idx > 0 && <RiArrowRightSLine className="size-3.5 shrink-0 text-text-tertiary rtl:rotate-180" aria-hidden />}
                  {item.to && !isLast ? (
                    <Link
                      to={item.to}
                      className="-mx-1 flex items-center gap-1.5 rounded-md px-1 py-0.5 text-caption-1-medium whitespace-nowrap text-text-tertiary no-underline transition-colors duration-150 hover:bg-background-primary-hover hover:text-text-secondary"
                    >
                      {item.avatarText && (
                        <span className="inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-accent-100 text-[10px] font-semibold text-accent-700">
                          {item.avatarText}
                        </span>
                      )}
                      {Icon && <Icon className="size-3.5 shrink-0" aria-hidden />}
                      <span>{item.label}</span>
                    </Link>
                  ) : (
                    <span
                      className={cx(
                        "flex items-center gap-1.5 text-caption-1-medium whitespace-nowrap",
                        isLast ? "text-text-secondary" : "text-text-tertiary",
                      )}
                    >
                      {item.avatarText && (
                        <span className="inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-background-tertiary-default text-[10px] font-semibold text-text-secondary">
                          {item.avatarText}
                        </span>
                      )}
                      {Icon && <Icon className="size-4 shrink-0" aria-hidden />}
                      <span>{item.label}</span>
                    </span>
                  )}
                </li>
              );
            })}
          </ol>
        </nav>
      )}
      <div className="flex w-full flex-wrap items-end justify-between gap-3">
        <div className="flex min-w-0 items-start gap-2.5">
          {onOpenMobileNav && (
            <button
              type="button"
              onClick={onOpenMobileNav}
              aria-label="Open navigation menu"
              className="mt-0.5 inline-flex size-9 shrink-0 cursor-pointer items-center justify-center rounded-2lg border border-border-button-default bg-background-primary-default text-text-primary shadow-xs transition-colors hover:bg-background-primary-hover lg:hidden"
            >
              <RiMenuLine className="size-5" aria-hidden />
            </button>
          )}
          <div className="flex min-w-0 flex-col gap-0.5 px-0.5">
            <h1 className="m-0 text-title-2-medium text-text-primary">{title}</h1>
            {subtitle && <p className="m-0 text-body-regular text-text-secondary">{subtitle}</p>}
          </div>
        </div>
        {actions && <div className="flex flex-wrap items-center justify-end gap-2.5">{actions}</div>}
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
    <section className="flex h-[132px] min-w-0 flex-col items-start justify-between rounded-2xl bg-background-secondary-default p-4 transition-colors duration-150 hover:bg-background-secondary-hover/70">
      <div className="flex w-full items-center justify-between gap-2">
        <span className="flex items-center rounded-md bg-stat-card-icon-background p-1.5 shadow-card">
          <Icon className="size-5 shrink-0 text-foreground-icon-primary" aria-hidden />
        </span>
        {item.subtitle && (
          <span className="truncate text-caption-1-medium text-text-tertiary">{item.subtitle}</span>
        )}
      </div>
      <div className="flex w-full flex-col gap-0.5">
        <p className="m-0 w-full truncate text-body-medium text-text-secondary">{item.label}</p>
        <div className="flex w-full flex-wrap items-center gap-2">
          <p className="m-0 text-title-1-medium whitespace-nowrap text-text-primary tabular-nums">
            {numeric !== null ? animated.toLocaleString() : item.value}
          </p>
          {item.delta && (
            <Chip variant="bold" color={item.deltaColor ?? "neutral"}>
              {item.delta}
            </Chip>
          )}
        </div>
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
      className={cx("grid w-full grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4", className)}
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

export function BuiFunnelCard({
  title,
  headline,
  delta,
  deltaColor = "lime",
  periodLabel,
  stages,
  emptyLabel = "No pipeline data yet",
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
        "flex min-h-[329px] w-full min-w-0 flex-col justify-between gap-4 rounded-2xl bg-background-secondary-default px-4 pt-4 pb-3",
        className,
      )}
    >
      <div className="flex w-full items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-body-medium text-text-secondary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-title-1-medium whitespace-nowrap text-text-primary tabular-nums">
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
          <span className="inline-flex h-8 shrink-0 items-center rounded-2lg border border-border-button-default bg-background-primary-default px-2.5 text-caption-1-medium whitespace-nowrap text-text-secondary shadow-xs">
            {periodLabel}
          </span>
        )}
      </div>

      {/* Stepped funnel visual */}
      <div className="flex min-h-[120px] flex-1 flex-col justify-center gap-2 py-1">
        {totalVal === 0 && stages.every((s) => s.value === 0) ? (
          <div className="flex h-full items-center justify-center rounded-xl border border-dashed border-separator-border px-4 py-8 text-center text-body-regular text-text-tertiary">
            {emptyLabel}
          </div>
        ) : (
          stages.map((stage, idx) => {
            const pct = Math.max(12, Math.round((stage.value / maxVal) * 100));
            const dimmed = hoveredIdx !== null && hoveredIdx !== idx;
            return (
              <div
                key={stage.label}
                onMouseEnter={() => setHoveredIdx(idx)}
                onMouseLeave={() => setHoveredIdx(null)}
                className={cx(
                  "flex items-center gap-3 transition-opacity duration-150",
                  dimmed && "opacity-45",
                )}
              >
                <div className="relative h-6 flex-1 overflow-hidden rounded-lg bg-background-tertiary-default/65">
                  <div
                    className="h-full rounded-lg transition-[width] duration-500 ease-out"
                    style={{ width: `${pct}%`, backgroundColor: stage.color }}
                  />
                </div>
                <span className="w-12 shrink-0 text-end text-caption-1-semibold text-text-secondary tabular-nums">
                  {stage.displayValue ?? stage.value.toLocaleString()}
                </span>
              </div>
            );
          })
        )}
      </div>

      {/* Bottom white inset summary tiles matching BoardUI Marketing Dashboard */}
      <div
        className=" -mx-2 -mb-1 grid grid-cols-2 gap-2 sm:grid-cols-4"
        style={{ gridTemplateColumns: stages.length <= 2 ? `repeat(${stages.length}, minmax(0, 1fr))` : undefined }}
      >
        {stages.map((stage, idx) => (
          <div
            key={stage.label}
            onMouseEnter={() => setHoveredIdx(idx)}
            onMouseLeave={() => setHoveredIdx(null)}
            className={cx(
              "flex min-w-0 flex-col items-start gap-px rounded-2lg bg-background-inner-default px-2.5 py-2 shadow-card transition-opacity duration-150",
              hoveredIdx !== null && hoveredIdx !== idx && "opacity-55",
            )}
          >
            <div className="flex min-w-0 max-w-full items-center gap-1.5">
              <span className="size-3 shrink-0 rounded-[4px]" style={{ backgroundColor: stage.color }} />
              <span className="truncate text-body-regular text-text-secondary">{stage.label}</span>
            </div>
            <span className="text-body-medium whitespace-nowrap text-text-primary tabular-nums">
              {stage.displayValue ?? stage.value.toLocaleString()}
            </span>
          </div>
        ))}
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
        "flex min-h-[329px] w-full min-w-0 flex-col justify-between gap-4 rounded-2xl bg-background-secondary-default px-4 pt-4 pb-3",
        className,
      )}
    >
      <div className="flex w-full items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-body-medium text-text-secondary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-title-1-medium whitespace-nowrap text-text-primary tabular-nums">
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
          <span className="inline-flex h-8 shrink-0 items-center rounded-2lg border border-border-button-default bg-background-primary-default px-2.5 text-caption-1-medium whitespace-nowrap text-text-secondary shadow-xs">
            {periodLabel}
          </span>
        )}
      </div>

      <div className="relative flex min-h-[155px] w-full flex-1 items-center justify-center">
        <svg viewBox="0 0 220 120" className="w-full max-w-[260px] overflow-visible" aria-hidden="true">
          {/* Background track arc */}
          <path
            d={`M ${cxPos - r} ${cyPos} A ${r} ${r} 0 0 1 ${cxPos + r} ${cyPos}`}
            fill="none"
            stroke="var(--color-chart-track)"
            strokeWidth={18}
            strokeLinecap="round"
          />
          {total > 0 &&
            nonZero.map((slice) => {
              const origIdx = slices.indexOf(slice);
              const share = slice.value / total;
              const segLen = share * circumference;
              const gap = nonZero.length > 1 ? 4 : 0;
              const drawLen = Math.max(2, segLen - gap);
              const offset = -accumulated;
              accumulated += segLen;
              const dimmed = hoveredIdx !== null && hoveredIdx !== origIdx;
              return (
                <path
                  key={slice.label}
                  d={`M ${cxPos - r} ${cyPos} A ${r} ${r} 0 0 1 ${cxPos + r} ${cyPos}`}
                  fill="none"
                  stroke={slice.color}
                  strokeWidth={hoveredIdx === origIdx ? 21 : 18}
                  strokeLinecap="round"
                  strokeDasharray={`${drawLen} ${circumference * 2}`}
                  strokeDashoffset={offset}
                  style={{
                    opacity: dimmed ? 0.35 : 1,
                    transition: "opacity 160ms ease, stroke-width 160ms ease",
                    cursor: "pointer",
                  }}
                  onMouseEnter={() => setHoveredIdx(origIdx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                />
              );
            })}
        </svg>
        <div className="pointer-events-none absolute inset-x-0 bottom-4 flex flex-col items-center justify-end">
          <span className="animate-number-fade text-display-4-medium text-text-primary tabular-nums">
            {activePct}
          </span>
          <span className="-mt-1 max-w-[140px] truncate text-caption-1-medium text-text-tertiary">
            {activeSub}
          </span>
        </div>
      </div>

      <div className="flex w-full flex-wrap items-center justify-center gap-x-4 gap-y-1.5 pb-1">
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
            <span className="size-3 shrink-0 rounded-[4px]" style={{ backgroundColor: slice.color }} />
            <span className="text-body-regular whitespace-nowrap text-text-secondary">{slice.label}</span>
            <span className="text-body-medium whitespace-nowrap text-text-primary tabular-nums">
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
  emptyLabel = "No activity recorded yet.",
  className,
}: {
  tabs: TabbedProgressTab[];
  emptyLabel?: string;
  className?: string;
}) {
  const [activeKey, setActiveKey] = useState(tabs[0]?.key ?? "");
  const active = tabs.find((t) => t.key === activeKey) ?? tabs[0];
  if (!active) return null;

  return (
    <section
      className={cx(
        "flex min-h-[329px] w-full min-w-0 flex-col gap-3 rounded-2xl bg-background-secondary-default px-4 pt-1 pb-3",
        className,
      )}
    >
      <div className="-mx-4 flex items-end justify-between gap-3 border-b border-separator-border px-4">
        <div role="tablist" className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
          {tabs.map((tab) => {
            const selected = tab.key === active.key;
            return (
              <button
                key={tab.key}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setActiveKey(tab.key)}
                className={cx(
                  "relative inline-flex shrink-0 cursor-pointer items-center border-b-2 px-2.5 py-2.5 whitespace-nowrap outline-none transition-colors duration-150",
                  selected
                    ? "border-accent-600 text-body-medium text-accent-600"
                    : "border-transparent text-body-regular text-text-primary hover:text-accent-600",
                )}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
        {active.metricHeader && (
          <span className="shrink-0 pb-2.5 text-caption-1-medium tracking-[0.06em] text-text-tertiary uppercase">
            {active.metricHeader}
          </span>
        )}
      </div>

      <div className="flex flex-1 flex-col gap-1.5 pt-0.5">
        {active.rows.length === 0 ? (
          <div className="flex flex-1 items-center justify-center py-8 text-body-regular text-text-tertiary">
            {emptyLabel}
          </div>
        ) : (
          active.rows.slice(0, 6).map((row) => {
            const Icon = row.icon;
            const inner = (
              <div className="relative flex h-9 items-center justify-between gap-3 overflow-hidden rounded-lg px-2.5 transition-colors hover:bg-background-primary-hover/60">
                <div
                  className="pointer-events-none absolute inset-y-0 start-0 rounded-lg transition-[width] duration-500 ease-out"
                  style={{
                    width: `${Math.min(100, Math.max(4, row.percent))}%`,
                    backgroundColor: row.tint ?? "var(--color-accent-100)",
                    opacity: 0.72,
                  }}
                />
                <span className="relative flex min-w-0 items-center gap-2">
                  {Icon && (
                    <span className="flex size-4 shrink-0 items-center justify-center">
                      <Icon className="size-4 text-text-secondary" aria-hidden />
                    </span>
                  )}
                  <span className="truncate text-body-regular text-text-primary">{row.label}</span>
                </span>
                <span className="relative shrink-0 text-body-medium text-text-primary tabular-nums">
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
        "flex w-full min-w-0 flex-col gap-4 rounded-2xl bg-background-secondary-default px-4 pt-4 pb-3",
        className,
      )}
    >
      <div className="flex w-full flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <p className="m-0 w-full truncate text-body-medium text-text-secondary">{title}</p>
          <div className="flex w-full items-center gap-2">
            <p className="m-0 animate-number-fade text-title-1-medium whitespace-nowrap text-text-primary tabular-nums">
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
            "-mx-2 -mb-1 grid gap-2",
            tiles.length === 2 ? "grid-cols-1 sm:grid-cols-2" : "grid-cols-1 sm:grid-cols-3",
          )}
        >
          {tiles.map((tile) => (
            <div
              key={tile.label}
              className="flex min-w-0 flex-col items-start gap-px rounded-2lg bg-background-inner-default px-2.5 py-2 shadow-card"
            >
              <div className="flex min-w-0 max-w-full items-center gap-1.5">
                <span className="size-3 shrink-0 rounded-[4px]" style={{ backgroundColor: tile.color }} />
                <span className="truncate text-body-regular text-text-secondary">{tile.label}</span>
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
        "relative flex h-9 min-w-[180px] items-center gap-2 rounded-full bg-background-secondary-default px-3 text-foreground-icon-tertiary ring-1 ring-transparent transition-all focus-within:bg-background-primary-default focus-within:ring-2 focus-within:ring-border-focus-ring",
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
        "flex w-full flex-col rounded-2xl border border-border-table bg-background-primary-default pt-2 pb-3",
        className,
      )}
    >
      <div className="flex w-full flex-col items-start gap-3 px-3 py-1.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-col justify-center">
          <p className="m-0 text-body-medium whitespace-nowrap text-text-tertiary">{kicker}</p>
          <p className="m-0 text-body-medium whitespace-nowrap text-text-primary">{totalLabel}</p>
        </div>
        {controls && (
          <div className="flex w-full flex-wrap items-center justify-start gap-2.5 sm:w-auto sm:justify-end">
            {controls}
          </div>
        )}
      </div>
      <div className="mt-2 w-full overflow-x-auto">{children}</div>
      {footer && <div className="px-3 pt-3">{footer}</div>}
    </section>
  );
}
