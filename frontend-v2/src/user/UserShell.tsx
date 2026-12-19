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
import { NotificationBell } from "./NotificationBell";
import { UserNav } from "./UserNav";

function routeLabel(pathname: string): string {
  if (pathname === "/user" || pathname === "/user/") return "Security Overview";
  if (pathname.startsWith("/user/projects/new")) return "New Project";
  if (/^\/user\/projects\/[^/]+\/scans\/[^/]+/.test(pathname)) return "Scan Report";
  if (/^\/user\/projects\/[^/]+/.test(pathname)) return "Project Workspace";
  if (pathname.startsWith("/user/projects")) return "Projects";
  if (pathname.startsWith("/user/pentesting")) return "Pentesting";
  if (pathname.startsWith("/user/notifications")) return "Alerts & Invites";
  if (pathname.startsWith("/user/invites")) return "Team Invitation";
  if (pathname.startsWith("/user/profile")) return "Profile";
  if (pathname.startsWith("/user/settings")) return "Settings";
  return "Workspace";
}

/** User workspace shell — strictly isolated from admin/*. */
export function UserShell() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [user, setUser] = useState<User | null>(null);
  const [navMode, setNavMode] = useState<NavSidebarMode>(() => readNavMode("user"));
  const [collapsed, setCollapsed] = useState(() => readNavCollapsed("user"));
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    applyTheme(readTheme(), { persist: false });
    applyInterfacePreferences();
    const unsubCollapse = subscribeNavCollapsed("user", setCollapsed);
    const unsubMode = subscribeNavMode("user", setNavMode);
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
        if (current.role === "admin") {
          navigate("/admin/", { replace: true });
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
      writeNavMode("user", "fixed");
      return;
    }
    if (navMode === "fixed") {
      setNavMode("manual");
      writeNavMode("user", "manual");
      setCollapsed(true);
      writeNavCollapsed("user", true);
      return;
    }
    const next = !collapsed;
    setCollapsed(next);
    writeNavCollapsed("user", next);
  }, [collapsed, navMode]);

  const onChangeNavMode = useCallback((mode: NavSidebarMode) => {
    setNavMode(mode);
    writeNavMode("user", mode);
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
    return <PageLoader fullPage label="Loading VERITAS workspace…" />;
  }

  return (
    <>
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <div className="flex min-h-screen w-full bg-[var(--bg-canvas)] text-[var(--text-primary)]">
        <UserNav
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
          {/* Sticky Top Command Bar */}
          <header className="sticky top-0 z-20 flex min-h-[54px] items-center justify-between gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 sm:px-6">
            <div className="flex min-w-0 items-center gap-2.5">
              <button
                type="button"
                aria-label="Open navigation menu"
                onClick={onOpenMobile}
                className="ss-btn ss-btn--secondary ss-btn--icon-sm lg:hidden"
              >
                <RiMenuLine className="size-4" aria-hidden="true" />
              </button>
              <Link to="/user/" className="flex items-center gap-2 text-[var(--text-primary)] no-underline lg:hidden">
                <BrandPrismMark size={20} />
              </Link>
              <div className="flex min-w-0 items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-muted)]">
                <span className="hidden sm:inline">Workspace</span>
                <span className="hidden sm:inline">/</span>
                <strong className="truncate font-semibold text-[var(--text-primary)]">
                  {routeLabel(pathname)}
                </strong>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <StatusDot tone="green" pulse label="Live" className="hidden sm:inline-flex" />
              <ThemeToggle appearance="segmented" />
              <NotificationBell />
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
