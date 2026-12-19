import type { HTMLAttributes, ReactNode, Ref } from "react";
import {
  RiAlertFill,
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiInformationFill,
  RiShieldCheckFill,
  RiSparklingFill,
} from "@remixicon/react";
import { cx } from "@/utils/cx";

export type BadgeTone =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "success"
  | "ai"
  | "neutral";

const TONE_CLASSES: Record<BadgeTone, string> = {
  critical: "bg-[var(--sev-crit-bg)] border-[var(--sev-crit-border)] text-[var(--sev-crit-ink)]",
  high: "bg-[var(--sev-high-bg)] border-[var(--sev-high-border)] text-[var(--sev-high-ink)]",
  medium: "bg-[var(--sev-med-bg)] border-[var(--sev-med-border)] text-[var(--sev-med-ink)]",
  low: "bg-[var(--sev-low-bg)] border-[var(--sev-low-border)] text-[var(--sev-low-ink)]",
  success: "bg-[var(--status-ok-bg)] border-[var(--status-ok-border)] text-[var(--status-ok-ink)]",
  ai: "bg-[var(--status-ai-bg)] border-[var(--status-ai-border)] text-[var(--status-ai-ink)]",
  neutral: "bg-[var(--status-neutral-bg)] border-[var(--status-neutral-border)] text-[var(--status-neutral-ink)]",
};

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
  size?: "sm" | "md";
  mono?: boolean;
  ref?: Ref<HTMLSpanElement>;
}

/** Accessible bordered badge — crisp text-on-tint contrast (>= 7.5:1) in Light & Deep Black. */
export function Badge({
  tone = "neutral",
  size = "md",
  mono = false,
  className,
  ref,
  ...props
}: BadgeProps) {
  return (
    <span
      ref={ref}
      className={cx(
        "inline-flex items-center gap-1.5 rounded-[4px] border font-semibold whitespace-nowrap leading-[1.25]",
        size === "sm" ? "px-1.5 py-0.5 text-[11px]" : "px-2 py-[3px] text-[11.5px]",
        mono && "font-mono",
        TONE_CLASSES[tone],
        className,
      )}
      {...props}
    />
  );
}

/** Non-color-only severity pill pairing icon shape + label + contrast border. */
export function SeverityBadge({
  severity,
  label,
  className,
}: {
  severity?: string | null;
  label?: string;
  className?: string;
}) {
  const s = (severity || "info").toLowerCase();
  if (s === "critical") {
    return (
      <Badge tone="critical" className={className}>
        <RiErrorWarningFill className="size-3.5 shrink-0" aria-hidden="true" />
        <span>{label || "Critical"}</span>
      </Badge>
    );
  }
  if (s === "high") {
    return (
      <Badge tone="high" className={className}>
        <RiAlertFill className="size-3.5 shrink-0" aria-hidden="true" />
        <span>{label || "High"}</span>
      </Badge>
    );
  }
  if (s === "medium") {
    return (
      <Badge tone="medium" className={className}>
        <RiShieldCheckFill className="size-3.5 shrink-0" aria-hidden="true" />
        <span>{label || "Medium"}</span>
      </Badge>
    );
  }
  if (s === "low") {
    return (
      <Badge tone="low" className={className}>
        <RiInformationFill className="size-3.5 shrink-0" aria-hidden="true" />
        <span>{label || "Low"}</span>
      </Badge>
    );
  }
  return (
    <Badge tone="neutral" className={className}>
      <RiInformationFill className="size-3.5 shrink-0" aria-hidden="true" />
      <span>{label || "Info"}</span>
    </Badge>
  );
}

export function AiBadge({ children = "AI Verified", className }: { children?: ReactNode; className?: string }) {
  return (
    <Badge tone="ai" className={className}>
      <RiSparklingFill className="size-3.5 shrink-0" aria-hidden="true" />
      <span>{children}</span>
    </Badge>
  );
}

export function SuccessBadge({ children = "Verified", className }: { children?: ReactNode; className?: string }) {
  return (
    <Badge tone="success" className={className}>
      <RiCheckboxCircleFill className="size-3.5 shrink-0" aria-hidden="true" />
      <span>{children}</span>
    </Badge>
  );
}

export function Counter({
  tone = "neutral",
  className,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { tone?: "primary" | "neutral" }) {
  return (
    <span
      className={cx(
        "inline-flex min-w-[20px] items-center justify-center rounded-[4px] border px-1.5 py-0.5 font-mono text-[11px] font-bold tabular-nums leading-none whitespace-nowrap",
        tone === "primary"
          ? "bg-[var(--btn-primary-bg)] border-[var(--btn-primary-edge)] text-[var(--btn-primary-ink)]"
          : "bg-[var(--bg-subtle)] border-[var(--border-subtle)] text-[var(--text-primary)]",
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
        "inline-flex items-center justify-center rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[var(--text-muted)] whitespace-nowrap",
        className,
      )}
      {...props}
    />
  );
}

export function StatusDot({
  tone = "green",
  label,
  pulse = false,
  className,
}: {
  tone?: "green" | "yellow" | "blue" | "rose" | "neutral";
  label: string;
  pulse?: boolean;
  className?: string;
}) {
  const toneStyles: Record<typeof tone, string> = {
    green: "border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-ink)]",
    yellow: "border-[var(--sev-med-border)] bg-[var(--sev-med-bg)] text-[var(--sev-med-ink)]",
    blue: "border-[var(--sev-low-border)] bg-[var(--sev-low-bg)] text-[var(--sev-low-ink)]",
    rose: "border-[var(--sev-crit-border)] bg-[var(--sev-crit-bg)] text-[var(--sev-crit-ink)]",
    neutral: "border-[var(--status-neutral-border)] bg-[var(--status-neutral-bg)] text-[var(--status-neutral-ink)]",
  };
  const dotColors: Record<typeof tone, string> = {
    green: "bg-[var(--status-ok-border)] text-[var(--status-ok-border)]",
    yellow: "bg-[var(--sev-med-border)] text-[var(--sev-med-border)]",
    blue: "bg-[var(--sev-low-border)] text-[var(--sev-low-border)]",
    rose: "bg-[var(--sev-crit-border)] text-[var(--sev-crit-border)]",
    neutral: "bg-[var(--status-neutral-border)] text-[var(--status-neutral-border)]",
  };

  return (
    <span
      className={cx(
        "inline-flex items-center gap-2 rounded-[6px] border px-2.5 py-1 text-[12px] font-semibold whitespace-nowrap",
        toneStyles[tone],
        className,
      )}
    >
      <span
        className={cx("size-2 shrink-0 rounded-full", dotColors[tone], pulse && "v-live-ring")}
        aria-hidden="true"
      />
      <span>{label}</span>
    </span>
  );
}
