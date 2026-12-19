import { cx } from "@/utils/cx";

export function Spinner({ size = "md", className }: { size?: "xs" | "sm" | "md" | "lg"; className?: string }) {
  const dims =
    size === "xs"
      ? "size-3.5 border-[1.5px]"
      : size === "sm"
        ? "size-4 border-2"
        : size === "lg"
          ? "size-7 border-[2.5px]"
          : "size-5 border-2";
  return (
    <span
      role="status"
      aria-label="Loading"
      className={cx(
        "inline-block shrink-0 animate-spin rounded-full border-[var(--border-subtle)] border-t-[var(--text-accent)]",
        dims,
        className,
      )}
    />
  );
}

export function PageLoader({
  label = "Loading workspace…",
  fullPage = false,
}: {
  label?: string;
  fullPage?: boolean;
}) {
  return (
    <div
      className={cx(
        "flex flex-col items-center justify-center gap-3 bg-[var(--bg-canvas)] px-4 py-12 text-center",
        fullPage && "min-h-screen",
      )}
    >
      <div className="flex size-11 items-center justify-center rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <Spinner size="md" />
      </div>
      <p className="m-0 text-[13px] font-medium text-[var(--text-muted)]">{label}</p>
    </div>
  );
}
