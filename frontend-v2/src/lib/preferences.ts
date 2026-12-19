export type UiDensity = "comfortable" | "compact";
export type MotionMode = "full" | "reduced";
export type TimestampFormat = "local" | "utc";
export type UserLandingRoute = "/user/" | "/user/projects" | "/user/scans" | "/user/pentesting";

export type UserPreferences = {
  emailSecurityAlerts: boolean;
  emailProductUpdates: boolean;
  emailWeeklyDigest: boolean;
  density: UiDensity;
  motion: MotionMode;
  timestampFormat: TimestampFormat;
  confirmDestructiveActions: boolean;
  liveStreamUpdates: boolean;
  autoExpandDiffOnCritical: boolean;
  defaultUserRoute: UserLandingRoute;
  showKeyboardHints: boolean;
};

const KEY = "veritas.user.preferences";
const PREFS_EVENT = "veritas:preferences-change";

export const DEFAULT_PREFERENCES: UserPreferences = {
  emailSecurityAlerts: true,
  emailProductUpdates: false,
  emailWeeklyDigest: false,
  density: "comfortable",
  motion: "full",
  timestampFormat: "local",
  confirmDestructiveActions: true,
  liveStreamUpdates: true,
  autoExpandDiffOnCritical: false,
  defaultUserRoute: "/user/",
  showKeyboardHints: true,
};

export function applyInterfacePreferences(prefs?: Partial<UserPreferences>): void {
  if (typeof document === "undefined") return;
  const resolved = prefs ? { ...DEFAULT_PREFERENCES, ...prefs } : readPreferences();
  document.documentElement.classList.toggle("density-compact", resolved.density === "compact");
  document.documentElement.classList.toggle("reduce-motion", resolved.motion === "reduced");
}

export function readPreferences(): UserPreferences {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return { ...DEFAULT_PREFERENCES };
    return { ...DEFAULT_PREFERENCES, ...JSON.parse(raw) };
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
}

export function writePreferences(next: UserPreferences) {
  try {
    localStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    /* ignore */
  }
  applyInterfacePreferences(next);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(PREFS_EVENT, { detail: next }));
  }
}

export function resetPreferences(): UserPreferences {
  const next = { ...DEFAULT_PREFERENCES };
  writePreferences(next);
  return next;
}

export function subscribePreferences(onChange: (next: UserPreferences) => void): () => void {
  if (typeof window === "undefined") return () => {};
  const onEvent = (e: Event) => {
    const detail = (e as CustomEvent<UserPreferences>).detail;
    if (detail) onChange(detail);
  };
  const onStorage = (e: StorageEvent) => {
    if (e.key === KEY) {
      const next = readPreferences();
      applyInterfacePreferences(next);
      onChange(next);
    }
  };
  window.addEventListener(PREFS_EVENT, onEvent);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(PREFS_EVENT, onEvent);
    window.removeEventListener("storage", onStorage);
  };
}

export function initialsFromName(name: string): string {
  const parts = (name || "").trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}
