import { useCallback, useEffect, useState } from "react";
import { Link, Outlet, useNavigate } from "react-router-dom";
import { RiMenuLine } from "@remixicon/react";
import { NotificationBell } from "./NotificationBell";
import { UserNav } from "./UserNav";
import { LoadingMark } from "../components/LoadingMark";
import { api } from "../lib/api";
import type { User } from "../lib/api";
import { readNavCollapsed, subscribeNavCollapsed, writeNavCollapsed } from "../lib/navPreference";
import { applyTheme, readTheme } from "../lib/theme";

/** User workspace shell — never mounts admin-area UI. */
export function UserShell() {
  const navigate = useNavigate();
  const [user, setUser] = useState<User | null>(null);
  const [collapsed, setCollapsed] = useState(() => readNavCollapsed("user"));
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    applyTheme(readTheme(), { persist: false });
    return subscribeNavCollapsed("user", setCollapsed);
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
          setTimeout(() => void checkAuth(retries - 1), 600);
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
    const next = !collapsed;
    setCollapsed(next);
    writeNavCollapsed("user", next);
  }, [collapsed]);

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
    return <LoadingMark fullPage label="Loading workspace…" size="lg" />;
  }

  return (
    <>
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <div className="flex min-h-screen w-full bg-background-full text-text-primary">
        <UserNav
          user={user}
          collapsed={collapsed}
          mobileOpen={mobileOpen}
          onCloseMobile={onCloseMobile}
          onToggle={onToggle}
          onLogout={onLogout}
        />
        <div className="flex min-w-0 flex-1 flex-col">
          {/* Mobile top header bar */}
          <div className="sticky top-0 z-20 flex items-center justify-between border-b border-separator-border bg-background-full/90 px-4 py-2.5 backdrop-blur-md lg:hidden">
            <div className="flex items-center gap-2.5">
              <button
                type="button"
                aria-label="Open navigation menu"
                onClick={onOpenMobile}
                className="inline-flex size-9 cursor-pointer items-center justify-center rounded-2lg border border-border-button-default bg-background-primary-default text-text-primary shadow-xs"
              >
                <RiMenuLine className="size-5" aria-hidden />
              </button>
              <Link to="/user/" className="flex items-center gap-2 no-underline">
                <img src="/brand/veritas-mark.png" alt="" width={24} height={24} className="size-6 rounded-md object-contain dark:bg-white dark:p-0.5" />
                <span className="text-body-semibold tracking-[0.06em] text-text-primary uppercase">VERITAS</span>
              </Link>
            </div>
            <NotificationBell variant="inline" />
          </div>

          <NotificationBell variant="floating" />

          <div id="main-content" tabIndex={-1} className="min-w-0 flex-1 outline-none lg:pe-14">
            <Outlet context={{ user, setUser, onOpenMobileNav: onOpenMobile }} />
          </div>
        </div>
      </div>
    </>
  );
}
