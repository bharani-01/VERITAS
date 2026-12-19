import { DotLottieReact } from "@lottiefiles/dotlottie-react";
import { useEffect, useState } from "react";
import loadingSrc from "../../assets/loading.lottie?url";
import scanLoadingSrc from "../../assets/scan-loading.lottie?url";
import { readPreferences, subscribePreferences } from "@/lib/preferences";
import { cx } from "@/utils/cx";

const LOTTIE_SIZES = { xs: 44, sm: 96, md: 168, lg: 240 } as const;

const lottieMemoryCache = new Map<string, ArrayBuffer>();
const lottieInFlight = new Map<string, Promise<ArrayBuffer | null>>();

function loadLottieCached(url: string): Promise<ArrayBuffer | null> {
  const cached = lottieMemoryCache.get(url);
  if (cached) return Promise.resolve(cached);
  const existing = lottieInFlight.get(url);
  if (existing) return existing;
  const promise = fetch(url)
    .then((res) => (res.ok ? res.arrayBuffer() : null))
    .then((buf) => {
      if (buf && buf.byteLength > 0) {
        lottieMemoryCache.set(url, buf);
        return buf;
      }
      return null;
    })
    .catch(() => null);
  lottieInFlight.set(url, promise);
  return promise;
}

function useReducedMotionActive(): boolean {
  const [reduced, setReduced] = useState(() => {
    const pref = readPreferences().motion === "reduced";
    const mq =
      typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    return Boolean(pref || mq);
  });

  useEffect(() => {
    const mq = typeof window !== "undefined" ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
    const sync = () => {
      setReduced(readPreferences().motion === "reduced" || Boolean(mq?.matches));
    };
    const unsubPrefs = subscribePreferences(() => sync());
    mq?.addEventListener("change", sync);
    return () => {
      unsubPrefs();
      mq?.removeEventListener("change", sync);
    };
  }, []);

  return reduced;
}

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

/** Shared Lottie mark using user-provided loading.lottie / scan-loading.lottie assets. */
export function LottieLoader({
  variant = "default",
  size = "md",
  className,
}: {
  variant?: "default" | "scan";
  size?: "xs" | "sm" | "md" | "lg";
  className?: string;
}) {
  const px = LOTTIE_SIZES[size];
  const src = variant === "scan" ? scanLoadingSrc : loadingSrc;
  const reduceMotion = useReducedMotionActive();
  const [loadedMap, setLoadedMap] = useState<Record<string, ArrayBuffer>>({});

  useEffect(() => {
    if (reduceMotion || lottieMemoryCache.has(src)) return;
    let active = true;
    void loadLottieCached(src).then((buf) => {
      if (active && buf) {
        setLoadedMap((prev) => ({ ...prev, [src]: buf }));
      }
    });
    return () => {
      active = false;
    };
  }, [src, reduceMotion]);

  const buffer = loadedMap[src] ?? lottieMemoryCache.get(src) ?? null;

  return (
    <span
      role="status"
      aria-label="Loading"
      className={cx("inline-flex shrink-0 items-center justify-center", className)}
      style={{ width: px, height: px }}
    >
      {reduceMotion || !buffer ? (
        <Spinner size={size === "lg" ? "lg" : size === "xs" ? "sm" : "md"} />
      ) : (
        <DotLottieReact data={buffer.slice(0)} loop autoplay style={{ width: px, height: px }} />
      )}
    </span>
  );
}

export function PageLoader({
  label = "Loading workspace…",
  fullPage = false,
  variant = "default",
  size = "md",
}: {
  label?: string;
  fullPage?: boolean;
  variant?: "default" | "scan";
  size?: "xs" | "sm" | "md" | "lg";
}) {
  return (
    <div
      className={cx(
        "flex w-full flex-col items-center justify-center gap-2 bg-[var(--bg-canvas)] px-4 py-12 text-center",
        fullPage && "min-h-screen",
      )}
    >
      <LottieLoader variant={variant} size={size} />
      {label ? <p className="m-0 text-[13px] font-medium text-[var(--text-muted)]">{label}</p> : null}
    </div>
  );
}
