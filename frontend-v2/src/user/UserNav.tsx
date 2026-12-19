import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import {
  RiArrowUpDownLine,
  RiCheckLine,
  RiCloseLine,
  RiCrosshair2Line,
  RiFolderShield2Line,
  RiHomeLine,
  RiLogoutBoxRLine,
  RiNotification3Line,
  RiSearchLine,
  RiSettings4Line,
  RiSideBarLine,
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

type NavEntry = {
  key: string;
  label: string;
  to: string;
  active: boolean;
  icon: typeof RiHomeLine;
  badge?: string;
};

/** User-only sidebar navigation. Never imported by or importing admin/* components. */
export function UserNav({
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
  const homeActive = pathname === "/user" || pathname === "/user/";
  const projectsActive =
    pathname.startsWith("/user/projects") || pathname.startsWith("/user/scans");
  const pentestingActive = pathname.startsWith("/user/pentesting");
  const notificationsActive = pathname.startsWith("/user/notifications");
  const profileActive = pathname.startsWith("/user/profile");
  const settingsActive = pathname.startsWith("/user/settings");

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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname]);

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

  useEffect(() => {
    if (searchOpen) {
      requestAnimationFrame(() => searchInputRef.current?.focus());
    }
  }, [searchOpen]);

  const primaryEntries: NavEntry[] = [
    { key: "home", label: "Overview", to: "/user/", active: homeActive, icon: RiHomeLine },
    { key: "projects", label: "Projects", to: "/user/projects", active: projectsActive, icon: RiFolderShield2Line },
    {
      key: "pentesting",
      label: "Pentesting",
      to: "/user/pentesting",
      active: pentestingActive,
      icon: RiCrosshair2Line,
      badge: "Soon",
    },
    {
      key: "notifications",
      label: "Alerts & Invites",
      to: "/user/notifications",
      active: notificationsActive,
      icon: RiNotification3Line,
    },
  ];

  const searchableEntries: NavEntry[] = [
    ...primaryEntries,
    { key: "profile", label: "Profile", to: "/user/profile", active: profileActive, icon: RiUserSmileLine },
    { key: "settings", label: "Settings", to: "/user/settings", active: settingsActive, icon: RiSettings4Line },
  ];

  const normalizedQuery = query.trim().toLowerCase();
  const visibleEntries = normalizedQuery
    ? searchableEntries.filter((item) => item.label.toLowerCase().includes(normalizedQuery))
    : primaryEntries;

  const isHoverExpandedNow =
    navMode === "hover" && (hoverExpanded || searchOpen || menuOpen || layoutMenuOpen);

  const renderSidebarBody = (isMobile: boolean) => {
    const isRail = !isMobile && (
      navMode === "fixed"
        ? false
        : navMode === "hover"
          ? !isHoverExpandedNow
          : collapsed
    );
    const isFloatingHover = !isMobile && navMode === "hover" && !isRail;

    return (
      <aside
        aria-label="Workspace navigation"
        onMouseEnter={!isMobile ? handleMouseEnter : undefined}
        onMouseLeave={!isMobile ? handleMouseLeave : undefined}
        className={cx(
          "v-sidebar-rail flex h-full shrink-0 flex-col justify-between border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] px-2.5 py-3.5",
          isFloatingHover && "absolute inset-y-0 left-0 z-40 shadow-[var(--shadow-float)]",
          isRail ? "w-[64px]" : "w-[244px]",
        )}
      >
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto [scrollbar-width:none]">
          <div
            className={cx(
              "flex items-center px-1.5 pb-3",
              isRail ? "flex-col gap-2.5" : "justify-between gap-2",
            )}
          >
            <Link
              to="/user/"
              aria-label="VERITAS Workspace"
              className="flex min-w-0 items-center gap-2.5 text-[var(--text-primary)] no-underline"
            >
              <BrandPrismMark size={24} />
              {!isRail ? (
                <span className="truncate text-[13px] font-bold tracking-[0.12em] uppercase">
                  VERITAS
                </span>
              ) : null}
            </Link>

            {isMobile ? (
              <button
                type="button"
                aria-label="Close navigation"
                onClick={onCloseMobile}
                className="ss-btn ss-btn--secondary ss-btn--icon-sm"
              >
                <RiCloseLine className="size-4" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <div className="pb-3">
            {searchOpen && !isRail ? (
              <div className="flex h-9 items-center gap-2 rounded-[6px] border border-[var(--focus-ring)] bg-[var(--bg-subtle)] px-2.5 ring-2 ring-[var(--focus-ring)]/20">
                <RiSearchLine className="size-4 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
                <input
                  ref={searchInputRef}
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Jump to page…"
                  aria-label="Filter navigation"
                  className="min-w-0 flex-1 border-0 bg-transparent text-[13px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
                />
                <button
                  type="button"
                  aria-label="Clear quick search"
                  onClick={() => {
                    setQuery("");
                    setSearchOpen(false);
                  }}
                  className="inline-flex size-5 cursor-pointer items-center justify-center rounded-[4px] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                >
                  <RiCloseLine className="size-3.5" aria-hidden="true" />
                </button>
              </div>
            ) : (
              <button
                type="button"
                aria-label="Quick Search"
                title={isRail ? "Quick Search (⌘K)" : undefined}
                onClick={() => {
                  if (isRail) {
                    if (navMode === "manual") onToggle();
                    else setHoverExpanded(true);
                  }
                  setSearchOpen(true);
                }}
                className={cx(
                  "flex h-9 w-full cursor-pointer items-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[12.5px] font-medium text-[var(--text-muted)] transition-colors hover:border-[var(--border-control)] hover:text-[var(--text-primary)]",
                  isRail ? "justify-center px-0" : "justify-between px-2.5",
                )}
              >
                <span className="flex items-center gap-2">
                  <RiSearchLine className="size-4 shrink-0" aria-hidden="true" />
                  {!isRail ? <span>Quick jump</span> : null}
                </span>
                {!isRail && showKeyHints ? <Kbd>⌘K</Kbd> : null}
              </button>
            )}
          </div>

          {!isRail ? (
            <span className="px-2 pb-1.5 text-[10.5px] font-bold tracking-[0.08em] text-[var(--text-muted)] uppercase">
              Workspace
            </span>
          ) : null}

          <nav className="flex flex-col gap-1">
            {visibleEntries.length === 0 ? (
              <p className="m-0 px-2 py-2 text-[12px] text-[var(--text-muted)]">No matches</p>
            ) : (
              visibleEntries.map((item) => {
                const Icon = item.icon;
                return (
                  <Link
                    key={item.key}
                    to={item.to}
                    aria-label={item.label}
                    aria-current={item.active ? "page" : undefined}
                    title={isRail ? item.label : undefined}
                    className={cx(
                      "flex h-9 items-center rounded-[6px] border no-underline transition-all",
                      isRail ? "justify-center px-0" : "justify-between px-2.5",
                      item.active
                        ? "v-nav-active font-semibold"
                        : "border-transparent font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <Icon className="size-4 shrink-0" aria-hidden="true" />
                      {!isRail ? <span className="truncate text-[13px]">{item.label}</span> : null}
                    </span>
                    {!isRail && item.badge ? (
                      <Badge
                        size="sm"
                        tone="neutral"
                      >
                        {item.badge}
                      </Badge>
                    ) : null}
                  </Link>
                );
              })
            )}
          </nav>
        </div>

        <div className="flex flex-col gap-1.5 border-t border-[var(--border-subtle)] pt-3">
          <Link
            to="/user/settings"
            aria-label="Settings"
            aria-current={settingsActive ? "page" : undefined}
            title={isRail ? "Settings" : undefined}
            className={cx(
              "flex h-9 items-center rounded-[6px] border no-underline transition-all",
              isRail ? "justify-center px-0" : "gap-2.5 px-2.5",
              settingsActive
                ? "v-nav-active font-semibold"
                : "border-transparent font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]",
            )}
          >
            <RiSettings4Line className="size-4 shrink-0" aria-hidden="true" />
            {!isRail ? <span className="text-[13px]">Settings</span> : null}
          </Link>

          {!isMobile ? (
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
                          writeNavCollapsed("user", true);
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

          <div className="relative" ref={wrapRef}>
            {menuOpen ? (
              <div
                role="menu"
                aria-label="Account"
                className={cx(
                  "absolute z-50 min-w-[228px] rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] p-1.5 shadow-[var(--shadow-float)]",
                  isRail ? "bottom-0 left-[calc(100%+10px)]" : "inset-x-0 bottom-[calc(100%+8px)]",
                )}
              >
                <div className="flex items-center gap-2.5 rounded-[6px] p-2">
                  <span className="inline-flex size-8 shrink-0 items-center justify-center overflow-hidden rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]">
                    {user.avatar ? (
                      <img src={avatarUrl(user.avatar)} alt="" className="size-full object-cover" />
                    ) : (
                      <span className="text-[11px] font-bold">{initialsFromName(user.display_name)}</span>
                    )}
                  </span>
                  <div className="flex min-w-0 flex-col">
                    <span className="truncate text-[13px] font-semibold text-[var(--text-primary)]">{handle}</span>
                    <span className="truncate text-[11.5px] text-[var(--text-muted)]">{user.email}</span>
                  </div>
                </div>
                <div className="my-1 h-px bg-[var(--border-subtle)]" />
                <Link
                  to="/user/profile"
                  role="menuitem"
                  onClick={() => setMenuOpen(false)}
                  className="flex items-center gap-2 rounded-[5px] px-2.5 py-2 text-[13px] font-medium text-[var(--text-primary)] no-underline hover:bg-[var(--bg-subtle)]"
                >
                  <RiUserSmileLine className="size-4 text-[var(--text-muted)]" aria-hidden="true" />
                  Profile
                </Link>
                <div className="my-1 h-px bg-[var(--border-subtle)]" />
                <button
                  type="button"
                  role="menuitem"
                  onClick={onLogout}
                  className="flex w-full cursor-pointer items-center gap-2 rounded-[5px] border-0 bg-transparent px-2.5 py-2 text-left text-[13px] font-semibold text-[var(--sev-crit-ink)] hover:bg-[var(--sev-crit-bg)]"
                >
                  <RiLogoutBoxRLine className="size-4" aria-hidden="true" />
                  Log out
                </button>
              </div>
            ) : null}

            <button
              type="button"
              aria-label={`Account menu for ${handle}`}
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              onClick={(e) => {
                e.stopPropagation();
                setMenuOpen((v) => !v);
              }}
              className={cx(
                "flex w-full cursor-pointer items-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] transition-colors outline-none hover:border-[var(--border-control)] focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                isRail ? "justify-center p-1.5" : "justify-between px-2 py-1.5",
              )}
            >
              <span className="flex min-w-0 items-center gap-2">
                <span className="inline-flex size-7 shrink-0 items-center justify-center overflow-hidden rounded-[5px] border border-[var(--border-subtle)] bg-[var(--btn-primary-bg)] text-[11px] font-bold text-[var(--btn-primary-ink)]">
                  {user.avatar ? (
                    <img src={avatarUrl(user.avatar)} alt="" className="size-full object-cover" />
                  ) : (
                    initialsFromName(user.display_name)
                  )}
                </span>
                {!isRail ? (
                  <span className="flex min-w-0 flex-col items-start">
                    <span className="max-w-[116px] truncate text-[12.5px] font-semibold text-[var(--text-primary)]">
                      {handle}
                    </span>
                    <span className="text-[11px] text-[var(--text-muted)]">Workspace</span>
                  </span>
                ) : null}
              </span>
              {!isRail ? (
                <RiArrowUpDownLine className="size-4 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
              ) : null}
            </button>
          </div>
        </div>
      </aside>
    );
  };

  return (
    <>
      <div
        className={cx(
          "sticky top-0 z-30 hidden h-screen shrink-0 lg:block",
          navMode === "hover" ? "relative w-[64px]" : collapsed && navMode === "manual" ? "w-[64px]" : "w-[244px]",
        )}
      >
        {renderSidebarBody(false)}
      </div>

      {mobileOpen ? (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Workspace navigation"
        >
          <button
            type="button"
            aria-label="Close navigation overlay"
            onClick={onCloseMobile}
            className="fixed inset-0 cursor-pointer border-0 bg-black/65 backdrop-blur-[2px]"
          />
          <div className="relative z-10 h-full">{renderSidebarBody(true)}</div>
        </div>
      ) : null}
    </>
  );
}
