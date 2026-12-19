import type { ReactNode } from "react";
import { cx } from "@/utils/cx";
import { Badge, type BadgeTone } from "../primitives/Badge";

export type ChartTile = {
  label: string;
  value: string | number;
  color: string;
};

export function ChartFrame({
  title,
  subtitle,
  headline,
  delta,
  deltaTone = "neutral",
  controls,
  tiles,
  calibrated = false,
  children,
  footer,
  className,
}: {
  title: string;
  subtitle?: string;
  headline?: string | number;
  delta?: string;
  deltaTone?: BadgeTone;
  controls?: ReactNode;
  tiles?: ChartTile[];
  calibrated?: boolean;
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cx(
        "flex h-full w-full min-w-0 flex-col justify-between gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4",
        calibrated && "v-panel-calibrated",
        className,
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <h2 className="m-0 truncate text-[14px] font-semibold text-[var(--text-primary)]">{title}</h2>
          {subtitle ? (
            <p className="m-0 truncate text-[12px] text-[var(--text-muted)]">{subtitle}</p>
          ) : null}
          {headline !== undefined ? (
            <div className="mt-0.5 flex flex-wrap items-center gap-2">
              <span className="text-[22px] leading-tight font-bold tracking-[-0.02em] text-[var(--text-primary)] tabular-nums">
                {typeof headline === "number" ? headline.toLocaleString() : headline}
              </span>
              {delta ? (
                <Badge size="sm" tone={deltaTone}>
                  {delta}
                </Badge>
              ) : null}
            </div>
          ) : null}
        </div>
        {controls ? <div className="flex shrink-0 flex-wrap items-center gap-2">{controls}</div> : null}
      </div>

      <div className="min-h-0 w-full flex-1">{children}</div>

      {tiles && tiles.length > 0 ? (
        <div
          className={cx(
            "grid gap-2",
            tiles.length === 2 ? "grid-cols-1 sm:grid-cols-2" : "grid-cols-1 sm:grid-cols-3",
          )}
        >
          {tiles.map((tile) => (
            <div
              key={tile.label}
              className="flex flex-col gap-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-2.5 py-2"
            >
              <span className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-muted)]">
                <span className="size-2 shrink-0 rounded-[2px]" style={{ backgroundColor: tile.color }} />
                <span className="truncate">{tile.label}</span>
              </span>
              <span className="text-[14px] font-bold text-[var(--text-primary)] tabular-nums">
                {typeof tile.value === "number" ? tile.value.toLocaleString() : tile.value}
              </span>
            </div>
          ))}
        </div>
      ) : null}

      {footer ? <div className="border-t border-[var(--border-subtle)] pt-2.5">{footer}</div> : null}
    </section>
  );
}
