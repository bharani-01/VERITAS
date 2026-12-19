import { useId } from "react";
import { cx } from "@/utils/cx";

/** High-contrast geometric VERITAS Prism SVG emblem — crisp in Pure Light & Deep Black. */
export function BrandPrismMark({ className, size = 24 }: { className?: string; size?: number }) {
  const gradId = `veritas-prism-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const height = Math.round((size * 22) / 28);
  return (
    <svg
      width={size}
      height={height}
      viewBox="0 0 36 28"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={cx("shrink-0", className)}
    >
      <defs>
        <linearGradient id={gradId} x1="19" y1="22" x2="34" y2="3" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#003380" />
          <stop offset="50%" stopColor="#1d63ed" />
          <stop offset="100%" stopColor="#60a5fa" />
        </linearGradient>
      </defs>
      <path
        d="M2.2 3.2H11.4C12.7 3.2 13.8 3.9 14.5 5.1L22.5 20.6L19.6 24.8H13.9C12.8 24.8 11.8 24.2 11.2 23.2L2.2 3.2Z"
        fill="currentColor"
      />
      <path d="M23.7 23.2L34.2 3.2L23.9 9.8L19.9 16.5L23.7 23.2Z" fill={`url(#${gradId})`} />
      <path d="M19.9 16.5L23.9 9.8L27.1 13.6L23.7 23.2L19.9 16.5Z" fill="#091533" opacity="0.72" />
      <path d="M23.9 9.8L34.2 3.2L27.1 13.6L23.9 9.8Z" fill="#60a5fa" opacity="0.55" />
    </svg>
  );
}

export function BrandLockup({ className }: { className?: string }) {
  return (
    <span className={cx("inline-flex items-center gap-2.5 text-[var(--text-primary)]", className)}>
      <BrandPrismMark size={26} />
      <span className="text-[14px] font-bold tracking-[0.14em] uppercase">VERITAS</span>
    </span>
  );
}
