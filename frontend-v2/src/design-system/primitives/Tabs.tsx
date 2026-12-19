import type { ReactNode } from "react";
import { cx } from "@/utils/cx";
import { Counter } from "./Badge";

export type TabItem<T extends string = string> = {
  id: T;
  label: string;
  count?: number;
  icon?: ReactNode;
};

/** Tactile solid-state segmented bar for switching workspace views or chart modes. */
export function Tabs<T extends string>({
  items,
  value,
  onChange,
  ariaLabel = "View tabs",
  size = "md",
  className,
}: {
  items: ReadonlyArray<TabItem<T>>;
  value: T;
  onChange: (next: T) => void;
  ariaLabel?: string;
  size?: "sm" | "md";
  className?: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={cx(
        "inline-flex flex-wrap items-center gap-1 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1",
        className,
      )}
    >
      {items.map((item) => {
        const active = item.id === value;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(item.id)}
            className={cx(
              "inline-flex cursor-pointer items-center gap-1.5 rounded-[5px] border font-semibold whitespace-nowrap transition-[background-color,color,border-color,transform] duration-100 active:scale-[0.98] outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
              size === "sm" ? "h-7 px-2.5 text-[12px]" : "h-8 px-3 text-[12.5px]",
              active
                ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                : "border-transparent bg-transparent text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]",
            )}
          >
            {item.icon}
            <span>{item.label}</span>
            {typeof item.count === "number" ? (
              <Counter tone={active ? "primary" : "neutral"}>{item.count}</Counter>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

/** Compact inline segmented control for chart toggles & filters. */
export function SegmentedSwitch<T extends string>({
  items,
  value,
  onChange,
  ariaLabel = "Display mode",
  className,
}: {
  items: ReadonlyArray<{ id: T; label: string }>;
  value: T;
  onChange: (next: T) => void;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={cx(
        "inline-flex items-center gap-0.5 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-subtle)] p-[3px]",
        className,
      )}
    >
      {items.map((item) => {
        const active = item.id === value;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(item.id)}
            className={cx(
              "h-6 cursor-pointer rounded-[4px] border px-2 text-[11.5px] font-semibold whitespace-nowrap transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
              active
                ? "border-[var(--border-control)] bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs"
                : "border-transparent bg-transparent text-[var(--text-muted)] hover:text-[var(--text-primary)]",
            )}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );
}
