import { DotLottieReact } from "@lottiefiles/dotlottie-react";
import { useEffect, useState } from "react";
import loadingSrc from "../assets/loading.lottie?url";
import scanLoadingSrc from "../assets/scan-loading.lottie?url";

type Props = {
  label?: string;
  size?: "xs" | "sm" | "md" | "lg";
  fullPage?: boolean;
  /** Compact scan-table spinner (user-provided Lottie). */
  variant?: "default" | "scan";
};

const SIZES = { xs: 56, sm: 120, md: 200, lg: 280 } as const;

const lottieMemoryCache = new Map<string, ArrayBuffer>();
const lottieInFlight = new Map<string, Promise<ArrayBuffer | null>>();

function loadLottieCached(url: string): Promise<ArrayBuffer | null> {
  const cached = lottieMemoryCache.get(url);
  if (cached) return Promise.resolve(cached);
  const existing = lottieInFlight.get(url);
  if (existing) return existing;
  // Never pass component AbortSignal: fast unmounts during Suspense transitions would abort fetch and log AbortError.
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

function usePrefersReducedMotion() {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setReduced(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);
  return reduced;
}

/** Shared Lottie loading mark for shells, page fetches, and in-table scan wait states. */
export function LoadingMark({
  label = "Loading…",
  size = "md",
  fullPage = false,
  variant = "default",
}: Props) {
  const px = SIZES[size];
  const src = variant === "scan" ? scanLoadingSrc : loadingSrc;
  const showLabel = Boolean(label);
  const reduceMotion = usePrefersReducedMotion();
  const [lottieData, setLottieData] = useState<ArrayBuffer | null>(() => lottieMemoryCache.get(src) ?? null);

  useEffect(() => {
    if (reduceMotion) return;
    const hit = lottieMemoryCache.get(src);
    if (hit) {
      setLottieData(hit);
      return;
    }
    let active = true;
    void loadLottieCached(src).then((buf) => {
      if (active && buf) setLottieData(buf);
    });
    return () => {
      active = false;
    };
  }, [src, reduceMotion]);

  const mark = (
    <div
      className={`loading-mark loading-mark-${size}${variant === "scan" ? " loading-mark-scan" : ""}`}
      role="status"
      aria-live="polite"
      aria-busy="true"
      aria-label={showLabel ? undefined : "Loading"}
    >
      {reduceMotion || !lottieData ? (
        <span className="loading-mark-static" style={{ width: px, height: px }} aria-hidden="true" />
      ) : (
        <DotLottieReact data={lottieData.slice(0)} loop autoplay style={{ width: px, height: px }} />
      )}
      {showLabel ? <p className="loading-mark-label">{label}</p> : null}
    </div>
  );

  if (fullPage) {
    return <div className="loading-screen">{mark}</div>;
  }

  return mark;
}
