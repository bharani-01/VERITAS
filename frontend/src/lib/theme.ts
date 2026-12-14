import { useSyncExternalStore } from "react";
import { flushSync } from "react-dom";

export type ThemeId = "light" | "dark";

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

export function readTheme(): ThemeId {
  if (typeof window === "undefined") return "light";
  try {
    return window.localStorage.getItem(KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

export function applyTheme(theme?: ThemeId, { persist = true }: { persist?: boolean } = {}) {
  const next: ThemeId = theme === "dark" ? "dark" : "light";
  if (typeof document === "undefined") return;
  document.documentElement.classList.toggle("dark", next === "dark");
  document.documentElement.setAttribute("data-theme", next);
  document.documentElement.style.colorScheme = next;
  if (persist) {
    try {
      window.localStorage.setItem(KEY, next);
    } catch {
      /* ignore */
    }
  }
  window.dispatchEvent(new CustomEvent(THEME_CHANGE_EVENT, { detail: next }));
}

function currentTheme(): ThemeId {
  if (typeof document === "undefined") return "light";
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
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
  if (typeof document === "undefined" || currentTheme() === theme) return;
  const transitionDocument = document as ViewTransitionDocument;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!transitionDocument.startViewTransition || reduceMotion) {
    applyTheme(theme);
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
      flushSync(() => applyTheme(theme));
    });
    await transition.ready;
    await transition.finished;
  } catch {
    if (currentTheme() !== theme) applyTheme(theme);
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
    applyTheme(event.newValue === "dark" ? "dark" : "light", { persist: false });
  };
  window.addEventListener(THEME_CHANGE_EVENT, onThemeChange);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(THEME_CHANGE_EVENT, onThemeChange);
    window.removeEventListener("storage", onStorage);
  };
}

export function useThemeMode(): ThemeId {
  return useSyncExternalStore(subscribe, currentTheme, () => "light");
}

export function cycleTheme(current?: ThemeId): ThemeId {
  const next: ThemeId = (current ?? readTheme()) === "dark" ? "light" : "dark";
  applyTheme(next);
  return next;
}

export function themeLabel(theme?: ThemeId): string {
  return (theme ?? readTheme()) === "dark" ? "Dark" : "Light";
}
