import type { HTMLAttributes, Ref } from "react";
import { cx, sortCx } from "@/utils/cx";

type ChipVariant = "bold" | "subtle" | "caption";
export type ChipColor =
  | "orange"
  | "lime"
  | "rose"
  | "yellow"
  | "cyan"
  | "blue"
  | "purple"
  | "neutral"
  | "gray"
  | "soft";

export const CHIP_COLORS: Record<ChipColor, string> = {
  orange: "bg-status-orange-background text-status-orange-text",
  lime: "bg-status-lime-background text-status-lime-text",
  rose: "bg-status-rose-background text-status-rose-text",
  yellow: "bg-status-yellow-background text-status-yellow-text",
  cyan: "bg-status-cyan-background text-status-cyan-text",
  blue: "bg-status-blue-background text-status-blue-text",
  purple: "bg-status-purple-background text-status-purple-text",
  neutral: "bg-background-tertiary-default text-text-secondary",
  gray: "bg-background-secondary-default text-text-primary",
  soft: "bg-background-secondary-default text-text-secondary",
};

export interface ChipProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: ChipVariant;
  color?: ChipColor;
  ref?: Ref<HTMLSpanElement>;
}

const styles = sortCx({
  base: "inline-flex items-center justify-center rounded-md px-1.5 whitespace-nowrap transition-[padding,font-size] duration-200 ease",
  variant: {
    bold: "py-0.5 text-body-2-medium",
    subtle: "py-0.5 text-body-2-medium",
    caption: "py-0.5 text-caption-1-medium",
  },
  color: CHIP_COLORS,
});

export function Chip({ variant = "bold", color = "neutral", className, ref, ...props }: ChipProps) {
  return (
    <span ref={ref} className={cx(styles.base, styles.variant[variant], styles.color[color], className)} {...props} />
  );
}

export function Counter({
  color = "neutral",
  className,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { color?: "primary" | "neutral" }) {
  return (
    <span
      className={cx(
        "inline-flex items-center justify-center rounded-sm px-1 py-px text-caption-1-semibold tracking-normal whitespace-nowrap",
        color === "primary" ? "bg-accent-400 text-white" : "bg-badge-neutral-background text-text-secondary",
        className,
      )}
      {...props}
    />
  );
}

export function Kbd({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return (
    <kbd
      className={cx(
        "inline-flex items-center justify-center rounded-full bg-kbd-background px-1.5 py-0.5 font-sans text-caption-1-semibold tracking-normal whitespace-nowrap text-kbd-foreground",
        className,
      )}
      {...props}
    />
  );
}

export function StatusDot({
  tone = "green",
  label,
}: {
  tone?: "green" | "yellow" | "indigo" | "rose" | "neutral";
  label: string;
}) {
  const haloMap = {
    green: "bg-status-dot-green-halo",
    yellow: "bg-status-dot-yellow-halo",
    indigo: "bg-status-dot-indigo-halo",
    rose: "bg-status-rose-background",
    neutral: "bg-background-tertiary-default",
  };
  const dotMap = {
    green: "bg-green-500",
    yellow: "bg-yellow-500",
    indigo: "bg-indigo-500",
    rose: "bg-rose-500",
    neutral: "bg-neutral-400",
  };
  return (
    <span className="inline-flex items-center gap-1.5 rounded-2lg border border-border-button-default bg-background-primary-default px-2.5 py-1 text-body-2-medium text-text-primary shadow-xs">
      <span className={cx("inline-flex size-3 shrink-0 items-center justify-center rounded-full", haloMap[tone])}>
        <span className={cx("size-1.5 rounded-full", dotMap[tone])} />
      </span>
      <span className="whitespace-nowrap">{label}</span>
    </span>
  );
}
