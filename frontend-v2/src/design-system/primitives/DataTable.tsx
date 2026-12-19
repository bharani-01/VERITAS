import type { ReactNode } from "react";
import { cx } from "@/utils/cx";

export function DataTableCard({
  kicker = "Total records",
  title,
  controls,
  children,
  footer,
  className,
}: {
  kicker?: string;
  title: ReactNode;
  controls?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cx(
        "flex w-full flex-col rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)]",
        className,
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="flex flex-col">
          <span className="text-[11px] font-bold tracking-[0.06em] text-[var(--text-muted)] uppercase">
            {kicker}
          </span>
          <span className="text-[14px] font-semibold text-[var(--text-primary)]">{title}</span>
        </div>
        {controls ? (
          <div className="flex flex-wrap items-center justify-end gap-2">{controls}</div>
        ) : null}
      </div>

      <div className="w-full overflow-x-auto">{children}</div>

      {footer ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-subtle)] px-4 py-2.5">
          {footer}
        </div>
      ) : null}
    </section>
  );
}
