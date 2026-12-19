export type NavArea = "admin" | "user";
export type NavSidebarMode = "hover" | "fixed" | "manual";

const NAV_CHANGE_EVENT = "veritas:nav-collapse-change";
const NAV_MODE_CHANGE_EVENT = "veritas:nav-mode-change";

function syncDocumentClass(collapsed: boolean): void {
  try {
    document.documentElement.classList.toggle("nav-pref-collapsed", collapsed);
  } catch {
    /* ignore */
  }
}

function storageKey(area: NavArea): string {
  return `veritas.${area}.navCollapsed`;
}

function modeStorageKey(area: NavArea): string {
  return `veritas.${area}.navMode`;
}

/** Per-area sidebar behavior mode — admin and user never share this state. */
export function readNavMode(area: NavArea): NavSidebarMode {
  try {
    const raw = localStorage.getItem(modeStorageKey(area));
    if (raw === "hover" || raw === "fixed" || raw === "manual") {
      return raw;
    }
    if (localStorage.getItem(storageKey(area)) === "1") {
      return "manual";
    }
  } catch {
    /* ignore */
  }
  return "hover";
}

export function writeNavMode(area: NavArea, mode: NavSidebarMode): void {
  try {
    localStorage.setItem(modeStorageKey(area), mode);
  } catch {
    /* ignore */
  }
  if (mode === "fixed") {
    writeNavCollapsed(area, false);
  } else if (mode === "hover") {
    writeNavCollapsed(area, true);
  }
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(NAV_MODE_CHANGE_EVENT, { detail: { area, mode } }));
  }
}

export function subscribeNavMode(
  area: NavArea,
  onChange: (mode: NavSidebarMode) => void,
): () => void {
  if (typeof window === "undefined") return () => {};
  const onEvent = (e: Event) => {
    const detail = (e as CustomEvent<{ area?: NavArea; mode?: NavSidebarMode }>).detail;
    if (detail?.area === area && (detail.mode === "hover" || detail.mode === "fixed" || detail.mode === "manual")) {
      onChange(detail.mode);
    }
  };
  const onStorage = (e: StorageEvent) => {
    if (e.key === modeStorageKey(area)) {
      const next = e.newValue;
      if (next === "hover" || next === "fixed" || next === "manual") {
        onChange(next);
      }
    }
  };
  window.addEventListener(NAV_MODE_CHANGE_EVENT, onEvent);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(NAV_MODE_CHANGE_EVENT, onEvent);
    window.removeEventListener("storage", onStorage);
  };
}

/** Per-area collapse preference — admin and user never share this state. */
export function readNavCollapsed(area: NavArea): boolean {
  try {
    const collapsed = localStorage.getItem(storageKey(area)) === "1";
    syncDocumentClass(collapsed);
    return collapsed;
  } catch {
    /* ignore */
  }
  syncDocumentClass(false);
  return false;
}

export function writeNavCollapsed(area: NavArea, collapsed: boolean): void {
  try {
    localStorage.setItem(storageKey(area), collapsed ? "1" : "0");
    localStorage.removeItem("veritas.navCollapsed");
  } catch {
    /* ignore */
  }
  syncDocumentClass(collapsed);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(NAV_CHANGE_EVENT, { detail: { area, collapsed } }));
  }
}

export function subscribeNavCollapsed(area: NavArea, onChange: (collapsed: boolean) => void): () => void {
  if (typeof window === "undefined") return () => {};
  const onEvent = (e: Event) => {
    const detail = (e as CustomEvent<{ area?: NavArea; collapsed?: boolean }>).detail;
    if (detail?.area === area && typeof detail.collapsed === "boolean") {
      onChange(detail.collapsed);
    }
  };
  const onStorage = (e: StorageEvent) => {
    if (e.key === storageKey(area)) {
      const next = e.newValue === "1";
      syncDocumentClass(next);
      onChange(next);
    }
  };
  window.addEventListener(NAV_CHANGE_EVENT, onEvent);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(NAV_CHANGE_EVENT, onEvent);
    window.removeEventListener("storage", onStorage);
  };
}
