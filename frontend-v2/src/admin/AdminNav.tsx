import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import {
  RiArrowUpDownLine,
  RiCheckLine,
  RiCloseLine,
  RiDashboardLine,
  RiFolder2Line,
  RiHistoryLine,
  RiLogoutBoxRLine,
  RiNotification3Line,
  RiSearchLine,
  RiSettings4Line,
  RiShieldCheckLine,
  RiSideBarLine,
  RiTeamLine,
  RiUserSmileLine,
} from "@remixicon/react";
import { Badge, BrandPrismMark, Kbd } from "@/design-system";
import type { User } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { writeNavCollapsed, type NavSidebarMode } from "@/lib/navPreference";
import { initialsFromName, readPreferences, subscribePreferences } from "@/lib/preferences";
import { cx } from "@/utils/cx";

type Props = {
  user: User;
  navMode: NavSidebarMode;
  collapsed: boolean;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onToggle: () => void;
  onChangeNavMode: (mode: NavSidebarMode) => void;
  onLogout: () => void;
};

type AdminNavEntry = {
  key: string;
  label: string;
  to: string;
  active: boolean;
  icon: typeof RiDashboardLine;
  badge?: string;
};

/** Admin-only sidebar navigation. Strictly isolated from user/* components. */
export function AdminNav({
  user,
  navMode,
  collapsed,
  mobileOpen,
  onCloseMobile,
  onToggle,
  onChangeNavMode,
  onLogout,
}: Props) {
  const { pathname } = useLocation();
  const homeActive = pathname === "/admin" || pathname === "/admin/";
  const usersActive = pathname.startsWith("/admin/directory");
  const notifsActive = pathname.startsWith("/admin/notifications");
  const filesActive = pathname.startsWith("/admin/files");
  const auditActive = pathname.startsWith("/admin/audit");
  const securityActive = pathname.startsWith("/admin/security");
  const profileActive = pathname.startsWith("/admin/profile");
  const settingsActive = pathname.startsWith("/admin/settings");

  const [menuOpen, setMenuOpen] = useState(false);
  const [layoutMenuOpen, setLayoutMenuOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [hoverExpanded, setHoverExpanded] = useState(false);
  const [showKeyHints, setShowKeyHints] = useState(() => readPreferences().showKeyboardHints);
  const [query, setQuery] = useState("");
  const wrapRef = useRef<HTMLDivElement>(null);
  const layoutRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const hoverTimerRef = useRef<number | null>(null);

  const handle = user.username ? `@${user.username}` : user.display_name;

  useEffect(() => {
    setMenuOpen(false);
    setLayoutMenuOpen(false);
    onCloseMobile();
  }, [pathname, onCloseMobile]);

  useEffect(() => {
    const unsub = subscribePreferences((p) => setShowKeyHints(p.showKeyboardHints));
    return () => {
      unsub();
      if (hoverTimerRef.current) window.clearTimeout(hoverTimerRef.current);
    };
  }, []);

  useEffect(() => {
    function onDoc(e: MouseEvent) {
      const target = e.target as Node;
      if (!wrapRef.current?.contains(target)) setMenuOpen(false);
      if (!layoutRef.current?.contains(target)) setLayoutMenuOpen(false);
    }
    function onKey(e: KeyboardEvent) {
      const key = typeof e.key === "string" ? e.key.toLowerCase() : "";
      if (key === "escape") {
        setMenuOpen(false);
        setLayoutMenuOpen(false);
        setSearchOpen(false);
        setQuery("");
        onCloseMobile();
      }
      if ((key === "l" || key === "k") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setSearchOpen(true);
        requestAnimationFrame(() => searchInputRef.current?.focus());
      }
      if (key === "b" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        onToggle();
      }
    }
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [onCloseMobile, onToggle]);

  const handleMouseEnter = () => {
    if (navMode !== "hover") return;
    if (hoverTimerRef.current) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    setHoverExpanded(true);
  };

  const handleMouseLeave = () => {
    if (navMode !== "hover") return;
    if (hoverTimerRef.current) window.clearTimeout(hoverTimerRef.current);
    hoverTimerRef.current = window.setTimeout(() => {
      setHoverExpanded(false);
    }, 150);
  };

  const isHoverExpandedNow =
    navMode === "hover" && (hoverExpanded || searchOpen || menuOpen || layoutMenuOpen);
  const isRail = !mobileOpen && (
    navMode === "fixed"
      ? false
      : navMode === "hover"
        ? !isHoverExpandedNow
        : collapsed
  );
  const isFloatingHover = !mobileOpen && navMode === "hover" && !isRail;

  const primaryEntries: AdminNavEntry[] = [
    { key: "dashboard", label: "Dashboard", to: "/admin/", active: homeActive, icon: RiDashboardLine },
    { key: "directory", label: "Users", to: "/admin/directory", active: usersActive, icon: RiTeamLine },
    { key: "security", label: "Security", to: "/admin/security", active: securityActive, icon: RiShieldCheckLine },
    { key: "audit", label: "Audit Log", to: "/admin/audit", active: auditActive, icon: RiHistoryLine },
    { key: "files", label: "File Manager", to: "/admin/files", active: filesActive, icon: RiFolder2Line },
    {
      key: "notifications",
      label: "Broadcasts",
      to: "/admin/notifications",
      active: notifsActive,
      icon: RiNotification3Line,
    },
  ];

  const preferenceEntries: AdminNavEntry[] = [
    { key: "profile", label: "Profile", to: "/admin/profile", active: profileActive, icon: RiUserSmileLine },
    { key: "settings", label: "Settings", to: "/admin/settings", active: settingsActive, icon: RiSettings4Line },
  ];

  const searchable = [...primaryEntries, ...preferenceEntries];
  const filteredResults = query.trim()
    ? searchable.filter((e) => e.label.toLowerCase().includes(query.trim().toLowerCase()))
    : [];

  return (
    <>
      {mobileOpen ? (
        <div
          aria-hidden="true"
          onClick={onCloseMobile}
          className="fixed inset-0 z-30 bg-black/70 backdrop-blur-[2px] lg:hidden"
        />
      ) : null}

      <div
        className={cx(
          "lg:sticky lg:top-0 lg:z-30 lg:h-screen lg:shrink-0",
          navMode === "hover" ? "lg:relative lg:w-[58px]" : collapsed && navMode === "manual" ? "lg:w-[58px]" : "lg:w-[232px]",
        )}
      >
      <aside
        aria-label="Admin navigation"
        onMouseEnter={handleMouseEnter}
        onMouseLeave={handleMouseLeave}
        className={cx(
          "v-sidebar-rail fixed inset-y-0 left-0 z-40 flex h-screen shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] transition-[width,transform,box-shadow] duration-200",
          navMode === "hover" ? "lg:absolute" : "lg:relative",
          isFloatingHover && "shadow-[var(--shadow-float)]",
          isRail ? "w-[58px]" : "w-[232px]",
          mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0",
        )}
      >
        <div
          className={cx(
            "flex h-[54px] shrink-0 items-center border-b border-[var(--border-subtle)] px-3",
            isRail ? "justify-center" : "justify-between gap-2",
          )}
        >
          {isRail ? (
            <Link
              to="/admin/"
              title="VERITAS Admin"
              aria-label="VERITAS Admin"
              className="flex size-8 items-center justify-center text-[var(--text-primary)] no-underline"
            >
              <BrandPrismMark size={20} />
            </Link>
          ) : (
            <>
              <Link to="/admin/" className="flex min-w-0 items-center gap-2 text-[var(--text-primary)] no-underline">
                <BrandPrismMark size={20} />
                <span className="truncate font-mono text-[13px] font-bold tracking-[0.14em] uppercase">
                  VERITAS
                </span>
                <Badge size="sm" tone="critical">Admin</Badge>
              </Link>
              <div className="flex items-center gap-1 lg:hidden">
                <button
                  type="button"
                  onClick={onCloseMobile}
                  aria-label="Close navigation"
                  className="inline-flex size-7 cursor-pointer items-center justify-center rounded-[5px] text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                >
                  <RiCloseLine className="size-4" aria-hidden="true" />
                </button>
              </div>
            </>
          )}
        </div>

        <div className="px-2.5 pt-3 pb-2">
          {isRail ? (
            <button
              type="button"
              onClick={() => {
                if (navMode === "manual") onToggle();
                else setHoverExpanded(true);
                setSearchOpen(true);
              }}
              aria-label="Search admin routes"
              title="Search (Ctrl+L)"
              className="mx-auto flex size-8 cursor-pointer items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:border-[var(--border-control)] hover:text-[var(--text-primary)]"
            >
              <RiSearchLine className="size-4" aria-hidden="true" />
            </button>
          ) : (
            <div className="relative">
              <div className="flex h-8 items-center gap-2 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 focus-within:border-[var(--focus-ring)]">
                <RiSearchLine className="size-3.5 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
                <input
                  ref={searchInputRef}
                  type="search"
                  value={query}
                  onFocus={() => setSearchOpen(true)}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setSearchOpen(true);
                  }}
                  placeholder="Jump to…"
                  aria-label="Quick navigation search"
                  className="min-w-0 flex-1 border-0 bg-transparent p-0 text-[12.5px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
                />
                {!query && showKeyHints ? <Kbd>⌃L</Kbd> : null}
              </div>

              {searchOpen && query.trim() ? (
                <div className="absolute top-[calc(100%+4px)] right-0 left-0 z-30 overflow-hidden rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-elevated)] p-1 shadow-[var(--shadow-float)]">
                  {filteredResults.length === 0 ? (
                    <p className="m-0 px-2.5 py-2 text-[12px] text-[var(--text-muted)]">No matches</p>
                  ) : (
                    filteredResults.map((item) => {
                      const Icon = item.icon;
                      return (
                        <Link
                          key={item.key}
                          to={item.to}
                          onClick={() => {
                            setQuery("");
                            setSearchOpen(false);
                          }}
                          className="flex items-center gap-2 rounded-[4px] px-2.5 py-1.5 text-[12.5px] font-medium text-[var(--text-primary)] no-underline hover:bg-[var(--bg-subtle)]"
                        >
                          <Icon className="size-3.5 text-[var(--text-accent)]" aria-hidden="true" />
                          <span>{item.label}</span>
                        </Link>
                      );
                    })
                  )}
                </div>
              ) : null}
            </div>
          )}
        </div>

        <nav className="flex flex-1 flex-col gap-5 overflow-y-auto px-2.5 py-2">
          <div>
            {!isRail ? (
              <div className="mb-1 px-2 text-[10.5px] font-bold tracking-[0.08em] text-[var(--text-muted)] uppercase">
                Console
              </div>
            ) : null}
            <ul className="m-0 flex list-none flex-col gap-0.5 p-0">
              {primaryEntries.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.key}>
                    <Link
                      to={item.to}
                      title={isRail ? item.label : undefined}
                      aria-current={item.active ? "page" : undefined}
                      className={cx(
                        "group flex h-9 items-center rounded-[6px] text-[13px] font-semibold no-underline transition-colors",
                        isRail ? "justify-center px-0" : "gap-2.5 px-2.5",
                        item.active
                          ? "v-nav-active bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]",
                      )}
                    >
                      <Icon
                        className={cx(
                          "size-4 shrink-0",
                          item.active ? "text-[var(--text-accent)]" : "text-[var(--text-muted)] group-hover:text-[var(--text-primary)]",
                        )}
                        aria-hidden="true"
                      />
                      {!isRail ? <span className="min-w-0 flex-1 truncate">{item.label}</span> : null}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>

          <div>
            {!isRail ? (
              <div className="mb-1 px-2 text-[10.5px] font-bold tracking-[0.08em] text-[var(--text-muted)] uppercase">
                Preferences
              </div>
            ) : null}
            <ul className="m-0 flex list-none flex-col gap-0.5 p-0">
              {preferenceEntries.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.key}>
                    <Link
                      to={item.to}
                      title={isRail ? item.label : undefined}
                      aria-current={item.active ? "page" : undefined}
                      className={cx(
                        "group flex h-9 items-center rounded-[6px] text-[13px] font-semibold no-underline transition-colors",
                        isRail ? "justify-center px-0" : "gap-2.5 px-2.5",
                        item.active
                          ? "v-nav-active bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]",
                      )}
                    >
                      <Icon
                        className={cx(
                          "size-4 shrink-0",
                          item.active ? "text-[var(--text-accent)]" : "text-[var(--text-muted)] group-hover:text-[var(--text-primary)]",
                        )}
                        aria-hidden="true"
                      />
                      {!isRail ? <span className="truncate">{item.label}</span> : null}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        </nav>

        <div ref={wrapRef} className="relative flex flex-col gap-1.5 border-t border-[var(--border-subtle)] p-2.5">
          {!mobileOpen ? (
            <div className="relative" ref={layoutRef}>
              {layoutMenuOpen ? (
                <div
                  role="menu"
                  aria-label="Sidebar control"
                  className={cx(
                    "absolute z-50 min-w-[196px] rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] p-1.5 shadow-[var(--shadow-float)]",
                    isRail ? "bottom-0 left-[calc(100%+10px)]" : "inset-x-0 bottom-[calc(100%+6px)]",
                  )}
                >
                  <div className="px-2 py-1 text-[11px] font-semibold tracking-[0.04em] text-[var(--text-muted)] uppercase">
                    Sidebar control
                  </div>
                  {(
                    [
                      { id: "fixed", label: "Expanded", active: navMode === "fixed" },
                      { id: "manual", label: "Collapsed", active: navMode === "manual" },
                      { id: "hover", label: "Expand on hover", active: navMode === "hover" },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      role="menuitemradio"
                      aria-checked={opt.active}
                      onClick={() => {
                        if (opt.id === "manual") {
                          onChangeNavMode("manual");
                          writeNavCollapsed("admin", true);
                        } else {
                          onChangeNavMode(opt.id);
                        }
                        setLayoutMenuOpen(false);
                        setHoverExpanded(false);
                      }}
                      className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[5px] border-0 bg-transparent px-2.5 py-1.5 text-left text-[12.5px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
                    >
                      <span>{opt.label}</span>
                      {opt.active ? <RiCheckLine className="size-3.5 text-[var(--accent)]" aria-hidden="true" /> : null}
                    </button>
                  ))}
                </div>
              ) : null}

              <button
                type="button"
                aria-label="Sidebar control"
                aria-haspopup="menu"
                aria-expanded={layoutMenuOpen}
                title={isRail ? "Sidebar control" : undefined}
                onClick={(e) => {
                  e.stopPropagation();
                  setMenuOpen(false);
                  setLayoutMenuOpen((v) => !v);
                }}
                className={cx(
                  "flex h-9 w-full cursor-pointer items-center rounded-[6px] border border-transparent bg-transparent text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]",
                  isRail ? "justify-center px-0" : "justify-between px-2.5",
                )}
              >
                <span className="flex items-center gap-2.5">
                  <RiSideBarLine className="size-4 shrink-0" aria-hidden="true" />
                  {!isRail ? <span className="text-[12.5px] font-medium">Sidebar</span> : null}
                </span>
                {!isRail ? (
                  <span className="text-[11px] font-mono text-[var(--text-muted)]">
                    {navMode === "fixed" ? "Fixed" : navMode === "hover" ? "Hover" : "Collapsed"}
                  </span>
                ) : null}
              </button>
            </div>
          ) : null}
          {menuOpen ? (
            <div
              role="menu"
              className="absolute right-2.5 bottom-[calc(100%+6px)] left-2.5 z-50 min-w-[190px] rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] p-1.5 shadow-[var(--shadow-float)]"
            >
              <Link
                to="/admin/profile"
                onClick={() => setMenuOpen(false)}
                className="flex items-center gap-2 rounded-[5px] px-2.5 py-2 text-[13px] font-medium text-[var(--text-primary)] no-underline hover:bg-[var(--bg-subtle)]"
              >
                <RiUserSmileLine className="size-4 text-[var(--text-muted)]" aria-hidden="true" />
                Profile
              </Link>
              <Link
                to="/admin/settings"
                onClick={() => setMenuOpen(false)}
                className="flex items-center gap-2 rounded-[5px] px-2.5 py-2 text-[13px] font-medium text-[var(--text-primary)] no-underline hover:bg-[var(--bg-subtle)]"
              >
                <RiSettings4Line className="size-4 text-[var(--text-muted)]" aria-hidden="true" />
                Settings
              </Link>
              <div className="my-1 h-px bg-[var(--border-subtle)]" />
              <button
                type="button"
                onClick={() => {
                  setMenuOpen(false);
                  onLogout();
                }}
                className="flex w-full cursor-pointer items-center gap-2 rounded-[5px] px-2.5 py-2 text-left text-[13px] font-medium text-[var(--sev-crit-ink)] hover:bg-[var(--sev-crit-bg)]"
              >
                <RiLogoutBoxRLine className="size-4" aria-hidden="true" />
                Sign out
              </button>
            </div>
          ) : null}

          <button
            type="button"
            onClick={() => setMenuOpen((o) => !o)}
            aria-expanded={menuOpen}
            aria-label="Administrator account menu"
            className={cx(
              "flex w-full cursor-pointer items-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-left transition-colors hover:border-[var(--border-control)]",
              isRail ? "justify-center" : "justify-between gap-2",
            )}
          >
            <span className="flex min-w-0 items-center gap-2">
              {user.avatar ? (
                <img
                  src={avatarUrl(user.avatar)}
                  alt=""
                  className="size-7 shrink-0 rounded-[5px] border border-[var(--border-subtle)] object-cover"
                />
              ) : (
                <span className="flex size-7 shrink-0 items-center justify-center rounded-[5px] bg-[var(--btn-primary-bg)] text-[11px] font-bold text-[var(--btn-primary-ink)]">
                  {initialsFromName(user.display_name || user.email)}
                </span>
              )}
              {!isRail ? (
                <span className="min-w-0">
                  <span className="block truncate text-[12.5px] font-semibold text-[var(--text-primary)]">
                    {user.display_name}
                  </span>
                  <span className="block truncate font-mono text-[11px] text-[var(--text-muted)]">
                    {handle}
                  </span>
                </span>
              ) : null}
            </span>
            {!isRail ? <RiArrowUpDownLine className="size-3.5 shrink-0 text-[var(--text-muted)]" aria-hidden="true" /> : null}
          </button>
        </div>
      </aside>
      </div>
    </>
  );
}
