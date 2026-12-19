import { useCallback, useEffect, useState } from "react";
import { Link, Outlet, useLocation, useNavigate } from "react-router-dom";
import { RiMenuLine } from "@remixicon/react";
import { BrandPrismMark, PageLoader, StatusDot, ThemeToggle } from "@/design-system";
import { api, type User } from "@/lib/api";
import {
  readNavCollapsed,
  readNavMode,
  subscribeNavCollapsed,
  subscribeNavMode,
  writeNavCollapsed,
  writeNavMode,
  type NavSidebarMode,
} from "@/lib/navPreference";
import { applyInterfacePreferences } from "@/lib/preferences";
import { applyTheme, readTheme } from "@/lib/theme";
import { AdminNav } from "./AdminNav";

function routeLabel(pathname: string): string {
  if (pathname === "/admin" || pathname === "/admin/") return "Admin Overview";
  if (/^\/admin\/directory\/[^/]+/.test(pathname)) return "Account Detail";
  if (pathname.startsWith("/admin/directory")) return "User Directory";
  if (pathname.startsWith("/admin/security")) return "Security & IPS";
  if (pathname.startsWith("/admin/audit")) return "Audit Log";
  if (pathname.startsWith("/admin/files")) return "File Manager";
  if (pathname.startsWith("/admin/notifications")) return "Broadcasts";
  if (pathname.startsWith("/admin/profile")) return "Profile";
  if (pathname.startsWith("/admin/settings")) return "Settings";
  return "Admin Console";
}

/** Admin workspace shell — strictly isolated from user/*. */
export function AdminShell() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [user, setUser] = useState<User | null>(null);
  const [navMode, setNavMode] = useState<NavSidebarMode>(() => readNavMode("admin"));
  const [collapsed, setCollapsed] = useState(() => readNavCollapsed("admin"));
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    applyTheme(readTheme(), { persist: false });
    applyInterfacePreferences();
    const unsubCollapse = subscribeNavCollapsed("admin", setCollapsed);
    const unsubMode = subscribeNavMode("admin", setNavMode);
    return () => {
      unsubCollapse();
      unsubMode();
    };
  }, []);

  useEffect(() => {
    let active = true;
    async function checkAuth(retries = 1) {
      try {
        const { user: current } = await api<{ user: User }>("/auth/me");
        if (!active) return;
        if (current.role !== "admin") {
          navigate("/user/", { replace: true });
          return;
        }
        setUser(current);
      } catch {
        if (!active) return;
        if (retries > 0) {
          window.setTimeout(() => void checkAuth(retries - 1), 600);
          return;
        }
        navigate("/");
      }
    }
    void checkAuth();
    return () => {
      active = false;
    };
  }, [navigate]);

  const onToggle = useCallback(() => {
    if (navMode === "hover") {
      setNavMode("fixed");
      writeNavMode("admin", "fixed");
      return;
    }
    if (navMode === "fixed") {
      setNavMode("manual");
      writeNavMode("admin", "manual");
      setCollapsed(true);
      writeNavCollapsed("admin", true);
      return;
    }
    const next = !collapsed;
    setCollapsed(next);
    writeNavCollapsed("admin", next);
  }, [collapsed, navMode]);

  const onChangeNavMode = useCallback((mode: NavSidebarMode) => {
    setNavMode(mode);
    writeNavMode("admin", mode);
  }, []);

  const onCloseMobile = useCallback(() => setMobileOpen(false), []);
  const onOpenMobile = useCallback(() => setMobileOpen(true), []);

  async function onLogout() {
    try {
      await api("/auth/logout", { method: "POST" });
    } catch {
      /* ignore */
    }
    navigate("/");
  }

  if (!user) {
    return <PageLoader fullPage label="Authenticating Admin Console…" />;
  }

  return (
    <>
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <div className="flex min-h-screen w-full bg-[var(--bg-canvas)] text-[var(--text-primary)]">
        <AdminNav
          user={user}
          navMode={navMode}
          collapsed={collapsed}
          mobileOpen={mobileOpen}
          onCloseMobile={onCloseMobile}
          onToggle={onToggle}
          onChangeNavMode={onChangeNavMode}
          onLogout={onLogout}
        />
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-20 flex min-h-[54px] items-center justify-between gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 sm:px-6">
            <div className="flex min-w-0 items-center gap-2.5">
              <button
                type="button"
                aria-label="Open admin menu"
                onClick={onOpenMobile}
                className="ss-btn ss-btn--secondary ss-btn--icon-sm lg:hidden"
              >
                <RiMenuLine className="size-4" aria-hidden="true" />
              </button>
              <Link to="/admin/" className="flex items-center gap-2 text-[var(--text-primary)] no-underline lg:hidden">
                <BrandPrismMark size={20} />
              </Link>
              <div className="flex min-w-0 items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-muted)]">
                <span className="hidden sm:inline">Admin</span>
                <span className="hidden sm:inline">/</span>
                <strong className="truncate font-semibold text-[var(--text-primary)]">
                  {routeLabel(pathname)}
                </strong>
              </div>
            </div>

            <div className="flex items-center gap-2.5">
              <StatusDot tone="rose" label="Admin Privilege" className="hidden sm:inline-flex" />
              <ThemeToggle appearance="segmented" />
            </div>
          </header>

          <div id="main-content" tabIndex={-1} className="min-w-0 flex-1 outline-none">
            <Outlet context={{ user, setUser, onOpenMobileNav: onOpenMobile }} />
          </div>
        </div>
      </div>
    </>
  );
}
