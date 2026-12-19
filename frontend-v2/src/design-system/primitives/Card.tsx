import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import {
  RiAlertLine,
  RiArrowRightSLine,
  RiCheckboxCircleLine,
  RiErrorWarningLine,
  RiInformationLine,
} from "@remixicon/react";
import { useCountUp } from "@/hooks/use-count-up";
import { cx } from "@/utils/cx";
import type { BadgeTone } from "./Badge";
import type { IconComponent } from "./Button";

export function Panel({
  children,
  calibrated = false,
  className,
}: {
  children: ReactNode;
  calibrated?: boolean;
  className?: string;
}) {
  return (
    <section
      className={cx(
        "rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4",
        calibrated && "v-panel-calibrated",
        className,
      )}
    >
      {children}
    </section>
  );
}

export type BreadcrumbItem = {
  label: string;
  to?: string;
};

export function PageHeader({
  breadcrumbs,
  title,
  subtitle,
  leading,
  actions,
  className,
}: {
  breadcrumbs?: BreadcrumbItem[];
  title: ReactNode;
  subtitle?: ReactNode;
  leading?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <header className={cx("flex w-full flex-col gap-2.5", className)}>
      {breadcrumbs && breadcrumbs.length > 0 ? (
        <nav aria-label="Breadcrumb" className="flex items-center overflow-x-auto [scrollbar-width:none]">
          <ol className="m-0 flex list-none items-center gap-1.5 p-0">
            {breadcrumbs.map((item, idx) => {
              const last = idx === breadcrumbs.length - 1;
              return (
                <li key={`${item.label}-${idx}`} className="flex items-center gap-1.5">
                  {idx > 0 ? (
                    <RiArrowRightSLine className="size-3.5 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
                  ) : null}
                  {item.to && !last ? (
                    <Link
                      to={item.to}
                      className="rounded-[4px] px-1 py-0.5 text-[12px] font-medium whitespace-nowrap text-[var(--text-muted)] no-underline hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
                    >
                      {item.label}
                    </Link>
                  ) : (
                    <span
                      className={cx(
                        "text-[12px] font-semibold whitespace-nowrap",
                        last ? "text-[var(--text-primary)]" : "text-[var(--text-muted)]",
                      )}
                    >
                      {item.label}
                    </span>
                  )}
                </li>
              );
            })}
          </ol>
        </nav>
      ) : null}
      <div className="flex w-full flex-wrap items-start justify-between gap-4 sm:items-center">
        <div className="flex min-w-0 items-center gap-3.5">
          {leading}
          <div className="flex min-w-0 flex-col gap-1">
            <h1 className="m-0 flex flex-wrap items-center gap-2.5 text-[24px] leading-[1.2] font-bold tracking-[-0.025em] text-[var(--text-primary)]">
              {title}
            </h1>
            {subtitle ? (
              <p className="m-0 text-[13.5px] leading-[1.45] text-[var(--text-muted)]">{subtitle}</p>
            ) : null}
          </div>
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">{actions}</div> : null}
      </div>
    </header>
  );
}

export type KpiItem = {
  label: string;
  value: number | string;
  delta?: string;
  deltaTone?: BadgeTone;
  icon: IconComponent;
  to?: string;
  subtitle?: string;
};

function deltaTextTone(tone?: BadgeTone): string {
  switch (tone) {
    case "critical":
      return "text-[var(--sev-crit-ink)]";
    case "high":
      return "text-[var(--sev-high-ink)]";
    case "medium":
      return "text-[var(--sev-med-ink)]";
    case "low":
      return "text-[var(--sev-low-ink)]";
    case "success":
      return "text-[var(--status-ok-ink)]";
    case "ai":
      return "text-[var(--badge-ai-ink)]";
    default:
      return "text-[var(--text-muted)]";
  }
}

export function KpiCard({ item }: { item: KpiItem }) {
  const numeric = typeof item.value === "number" ? item.value : null;
  const animated = useCountUp(numeric ?? 0);
  const Icon = item.icon;
  const card = (
    <article
      className={cx(
        "group flex min-h-[92px] flex-col justify-between gap-2.5 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 transition-colors",
        item.to && "hover:border-[var(--border-control)] hover:bg-[var(--bg-subtle)]/65",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[12.5px] font-semibold text-[var(--text-muted)]">{item.label}</span>
        <span className="flex size-7 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
          <Icon className="size-4" aria-hidden="true" />
        </span>
      </div>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="text-[24px] leading-none font-bold tracking-[-0.02em] text-[var(--text-primary)] tabular-nums">
          {numeric !== null ? animated.toLocaleString() : item.value}
        </span>
        {item.delta ? (
          <span className={cx("text-[12px] font-semibold whitespace-nowrap tabular-nums", deltaTextTone(item.deltaTone))}>
            {item.delta}
          </span>
        ) : item.subtitle ? (
          <span className="text-[11.5px] font-medium text-[var(--text-muted)]">{item.subtitle}</span>
        ) : null}
      </div>
    </article>
  );

  if (item.to) {
    return (
      <Link to={item.to} className="block no-underline">
        {card}
      </Link>
    );
  }
  return card;
}

export function KpiGrid({ items, className }: { items: KpiItem[]; className?: string }) {
  return (
    <section
      aria-label="Key metrics"
      className={cx("grid w-full grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4", className)}
    >
      {items.map((item) => (
        <KpiCard key={item.label} item={item} />
      ))}
    </section>
  );
}

export function AlertBanner({
  tone = "info",
  title,
  children,
  action,
  className,
}: {
  tone?: "info" | "success" | "warning" | "error";
  title?: string;
  children: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  const styles: Record<typeof tone, string> = {
    info: "border-[var(--sev-low-border)] bg-[var(--sev-low-bg)] text-[var(--sev-low-ink)]",
    success: "border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-ink)]",
    warning: "border-[var(--sev-med-border)] bg-[var(--sev-med-bg)] text-[var(--sev-med-ink)]",
    error: "border-[var(--sev-crit-border)] bg-[var(--sev-crit-bg)] text-[var(--sev-crit-ink)]",
  };
  const Icon =
    tone === "error"
      ? RiErrorWarningLine
      : tone === "warning"
        ? RiAlertLine
        : tone === "success"
          ? RiCheckboxCircleLine
          : RiInformationLine;

  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={cx(
        "flex flex-wrap items-center justify-between gap-3 rounded-[8px] border px-4 py-3 text-[13px]",
        styles[tone],
        className,
      )}
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <Icon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <div className="flex min-w-0 flex-col gap-0.5">
          {title ? <strong className="font-semibold">{title}</strong> : null}
          <div>{children}</div>
        </div>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  className,
}: {
  icon?: IconComponent;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cx(
        "flex flex-col items-center justify-center gap-3 rounded-[8px] border border-dashed border-[var(--border-strong)] bg-[var(--bg-subtle)]/50 px-6 py-10 text-center",
        className,
      )}
    >
      {Icon ? (
        <span className="flex size-10 items-center justify-center rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-accent)]">
          <Icon className="size-5" aria-hidden="true" />
        </span>
      ) : null}
      <div className="flex flex-col gap-1">
        <h3 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">{title}</h3>
        {description ? (
          <p className="m-0 max-w-md text-[13px] text-[var(--text-muted)]">{description}</p>
        ) : null}
      </div>
      {action ? <div className="pt-1">{action}</div> : null}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      aria-hidden="true"
      className={cx("animate-pulse rounded-[6px] bg-[var(--bg-subtle)]", className)}
    />
  );
}
