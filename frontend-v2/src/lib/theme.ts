import { useSyncExternalStore } from "react";
import { flushSync } from "react-dom";

export type ThemeId = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const KEY = "veritas.theme";
const THEME_CHANGE_EVENT = "veritas:theme-change";
const THEME_TRANSITION_DURATION = 720;
const THEME_TRANSITION_EASING = "cubic-bezier(0.16, 1, 0.3, 1)";
const THEME_TRANSITION_STYLE_ID = "boardui-theme-transition-style";

type ThemeTransitionOrigin = { x: number; y: number };

type ViewTransition = {
  ready: Promise<void>;
  finished: Promise<void>;
};

type ViewTransitionDocument = Document & {
  startViewTransition?: (update: () => void) => ViewTransition;
};

let themeTransitionRunning = false;

function parseThemePref(raw: string | null | undefined): ThemeId {
  if (raw === "light" || raw === "dark" || raw === "system") return raw;
  return "system";
}

export function resolveTheme(pref?: ThemeId): ResolvedTheme {
  const mode = pref ?? readTheme();
  if (mode === "light" || mode === "dark") return mode;
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches) {
    return "dark";
  }
  return "light";
}

export function readTheme(): ThemeId {
  if (typeof window === "undefined") return "system";
  try {
    return parseThemePref(window.localStorage.getItem(KEY));
  } catch {
    return "system";
  }
}

export function applyTheme(theme?: ThemeId, { persist = true }: { persist?: boolean } = {}) {
  const nextPref: ThemeId = theme === undefined ? readTheme() : parseThemePref(theme);
  const resolved: ResolvedTheme = resolveTheme(nextPref);
  if (typeof document === "undefined") return;
  document.documentElement.classList.toggle("dark", resolved === "dark");
  document.documentElement.setAttribute("data-theme", resolved);
  document.documentElement.setAttribute("data-theme-preference", nextPref);
  document.documentElement.style.colorScheme = resolved;
  if (persist) {
    try {
      window.localStorage.setItem(KEY, nextPref);
    } catch {
      /* ignore */
    }
  }
  window.dispatchEvent(new CustomEvent(THEME_CHANGE_EVENT, { detail: { preference: nextPref, resolved } }));
}

function currentTheme(): ResolvedTheme {
  if (typeof document === "undefined") return "light";
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
}

function currentPreference(): ThemeId {
  if (typeof document === "undefined") return "system";
  const attr = document.documentElement.getAttribute("data-theme-preference");
  if (attr === "light" || attr === "dark" || attr === "system") return attr;
  return readTheme();
}

function createBlurCircleMask() {
  const svg = [
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">',
    '<defs><filter id="blur" x="-50%" y="-50%" width="200%" height="200%">',
    '<feGaussianBlur stdDeviation="2" /></filter></defs>',
    '<circle cx="50" cy="50" r="42" fill="white" filter="url(#blur)" />',
    "</svg>",
  ].join("");
  return `url("data:image/svg+xml,${encodeURIComponent(svg)}")`;
}

function installThemeTransitionStyle(origin: ThemeTransitionOrigin, radius: number, duration: number) {
  document.getElementById(THEME_TRANSITION_STYLE_ID)?.remove();
  const mask = createBlurCircleMask();
  const finalMaskSize = radius * 2.5;
  const finalMaskX = origin.x - finalMaskSize / 2;
  const finalMaskY = origin.y - finalMaskSize / 2;
  const style = document.createElement("style");
  style.id = THEME_TRANSITION_STYLE_ID;
  style.textContent = `
    ::view-transition-new(root) {
      -webkit-mask-image: ${mask};
      mask-image: ${mask};
      -webkit-mask-repeat: no-repeat;
      mask-repeat: no-repeat;
      animation: boardui-theme-mask-reveal ${duration}ms ${THEME_TRANSITION_EASING} both;
      transform-origin: ${origin.x}px ${origin.y}px;
      will-change: -webkit-mask-size, -webkit-mask-position, mask-size, mask-position;
    }
    @keyframes boardui-theme-mask-reveal {
      from {
        -webkit-mask-position: ${origin.x}px ${origin.y}px;
        mask-position: ${origin.x}px ${origin.y}px;
        -webkit-mask-size: 0px 0px;
        mask-size: 0px 0px;
      }
      to {
        -webkit-mask-position: ${finalMaskX}px ${finalMaskY}px;
        mask-position: ${finalMaskX}px ${finalMaskY}px;
        -webkit-mask-size: ${finalMaskSize}px ${finalMaskSize}px;
        mask-size: ${finalMaskSize}px ${finalMaskSize}px;
      }
    }
  `;
  document.head.appendChild(style);
  return style;
}

export async function applyThemeWithTransition(
  theme: ThemeId,
  {
    origin = null,
    element = null,
    duration = THEME_TRANSITION_DURATION,
  }: {
    origin?: ThemeTransitionOrigin | null;
    element?: HTMLElement | null;
    duration?: number;
  } = {},
) {
  if (typeof document === "undefined") return;
  const nextPref = parseThemePref(theme);
  const nextResolved = resolveTheme(nextPref);
  if (currentPreference() === nextPref && currentTheme() === nextResolved) return;

  const transitionDocument = document as ViewTransitionDocument;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!transitionDocument.startViewTransition || reduceMotion || nextResolved === currentTheme()) {
    applyTheme(nextPref);
    return;
  }
  if (themeTransitionRunning) return;

  const rect = element?.getBoundingClientRect();
  const fallback = rect
    ? { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 }
    : { x: window.innerWidth / 2, y: window.innerHeight / 2 };
  const x = Math.min(Math.max(origin?.x ?? fallback.x, 0), window.innerWidth);
  const y = Math.min(Math.max(origin?.y ?? fallback.y, 0), window.innerHeight);
  const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));

  themeTransitionRunning = true;
  document.documentElement.classList.add("theme-transitioning");
  const transitionStyle = installThemeTransitionStyle({ x, y }, radius, duration);
  try {
    const transition = transitionDocument.startViewTransition(() => {
      flushSync(() => applyTheme(nextPref));
    });
    await transition.ready;
    await transition.finished;
  } catch {
    applyTheme(nextPref);
  } finally {
    transitionStyle.remove();
    document.documentElement.classList.remove("theme-transitioning");
    themeTransitionRunning = false;
  }
}

function subscribe(onStoreChange: () => void) {
  const onThemeChange = () => onStoreChange();
  const onStorage = (event: StorageEvent) => {
    if (event.key !== KEY) return;
    applyTheme(parseThemePref(event.newValue), { persist: false });
  };
  const mq = typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  const onMediaChange = () => {
    if (readTheme() === "system") {
      applyTheme("system", { persist: false });
    }
  };
  window.addEventListener(THEME_CHANGE_EVENT, onThemeChange);
  window.addEventListener("storage", onStorage);
  mq?.addEventListener("change", onMediaChange);
  return () => {
    window.removeEventListener(THEME_CHANGE_EVENT, onThemeChange);
    window.removeEventListener("storage", onStorage);
    mq?.removeEventListener("change", onMediaChange);
  };
}

export function useThemeMode(): ResolvedTheme {
  return useSyncExternalStore(subscribe, currentTheme, () => "light");
}

export function useThemePreference(): ThemeId {
  return useSyncExternalStore(subscribe, currentPreference, () => "system");
}

export function cycleTheme(current?: ThemeId): ThemeId {
  const cur = current ?? readTheme();
  const next: ThemeId = cur === "system" ? "light" : cur === "light" ? "dark" : "system";
  applyTheme(next);
  return next;
}

export function themeLabel(theme?: ThemeId): string {
  const mode = theme ?? readTheme();
  if (mode === "system") return "System";
  return mode === "dark" ? "Dark" : "Light";
}
