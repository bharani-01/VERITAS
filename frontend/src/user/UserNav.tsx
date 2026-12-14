import { useEffect, useId, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import {
  RiAddCircleLine,
  RiArrowUpDownLine,
  RiCloseLine,
  RiFolderShield2Line,
  RiHome7Fill,
  RiHomeLine,
  RiLogoutBoxRLine,
  RiSearchLine,
  RiSettings4Line,
  RiSideBarFill,
  RiUser3Fill,
  RiUserSmileLine,
} from "@remixicon/react";
import type { User } from "../lib/api";
import { avatarUrl } from "../lib/avatars";
import { initialsFromName } from "../lib/preferences";
import { ThemeToggle } from "../components/boardui/ThemeToggle";
import { Kbd } from "../components/boardui/Chip";
import { cx } from "@/utils/cx";

type Props = {
  user: User;
  collapsed: boolean;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onToggle: () => void;
  onLogout: () => void;
};

type NavEntry = {
  key: string;
  label: string;
  to: string;
  active: boolean;
  icon: typeof RiHomeLine;
};

function CollapseGlyph({ className }: { className?: string }) {
  const filterId = `user-sidebar-emboss-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  return (
    <>
      <svg aria-hidden width="0" height="0" className="absolute">
        <filter id={filterId} colorInterpolationFilters="sRGB">
          <feOffset in="SourceAlpha" dy="1" result="lowered" />
          <feFlood style={{ floodColor: "var(--color-border-button-white)" }} result="light" />
          <feComposite in="light" in2="lowered" operator="in" result="highlight" />
          <feComposite in="SourceAlpha" in2="lowered" operator="out" result="rim" />
          <feFlood floodColor="#000" floodOpacity="0.08" result="dark" />
          <feComposite in="dark" in2="rim" operator="in" result="shade" />
          <feMerge>
            <feMergeNode in="highlight" />
            <feMergeNode in="SourceGraphic" />
            <feMergeNode in="shade" />
          </feMerge>
        </filter>
      </svg>
      <RiSideBarFill className={className} style={{ filter: `url(#${filterId})` }} aria-hidden />
    </>
  );
}

/** User-only BoardUI floating navigation. Never mounted by admin routes. */
export function UserNav({ user, collapsed, mobileOpen, onCloseMobile, onToggle, onLogout }: Props) {
  const { pathname } = useLocation();
  const homeActive = pathname === "/user" || pathname === "/user/";
  const newProjectActive = pathname === "/user/projects/new";
  const projectsActive =
    !newProjectActive && (pathname.startsWith("/user/projects") || pathname.startsWith("/user/scans"));
  const profileActive = pathname.startsWith("/user/profile");
  const settingsActive = pathname.startsWith("/user/settings");

  const defaultTab = profileActive || settingsActive ? "account" : "workspace";
  const [tab, setTab] = useState<"workspace" | "account">(defaultTab);
  const [menuOpen, setMenuOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [query, setQuery] = useState("");
  const wrapRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const handle = user.username ? `@${user.username}` : user.display_name;

  useEffect(() => {
    setTab(profileActive || settingsActive ? "account" : "workspace");
  }, [profileActive, settingsActive]);

  useEffect(() => {
    setMenuOpen(false);
    onCloseMobile();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname]);

  useEffect(() => {
    function onDoc(e: MouseEvent) {
      if (!wrapRef.current?.contains(e.target as Node)) setMenuOpen(false);
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setMenuOpen(false);
        setSearchOpen(false);
        setQuery("");
        onCloseMobile();
      }
      if (e.key.toLowerCase() === "l" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setSearchOpen(true);
        requestAnimationFrame(() => searchInputRef.current?.focus());
      }
    }
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [onCloseMobile]);

  useEffect(() => {
    if (searchOpen) {
      requestAnimationFrame(() => searchInputRef.current?.focus());
    }
  }, [searchOpen]);

  const workspaceEntries: NavEntry[] = [
    { key: "home", label: "Overview", to: "/user/", active: homeActive, icon: RiHomeLine },
    { key: "projects", label: "Projects", to: "/user/projects", active: projectsActive, icon: RiFolderShield2Line },
    { key: "new-project", label: "New project", to: "/user/projects/new", active: newProjectActive, icon: RiAddCircleLine },
  ];

  const accountEntries: NavEntry[] = [
    { key: "profile", label: "Profile", to: "/user/profile", active: profileActive, icon: RiUserSmileLine },
    { key: "settings", label: "Settings", to: "/user/settings", active: settingsActive, icon: RiSettings4Line },
  ];

  const allEntries = [...workspaceEntries, ...accountEntries];
  const normalizedQuery = query.trim().toLowerCase();
  const visibleEntries = normalizedQuery
    ? allEntries.filter((item) => item.label.toLowerCase().includes(normalizedQuery))
    : tab === "workspace"
      ? workspaceEntries
      : accountEntries;

  const renderSidebarBody = (isMobile: boolean) => {
    const isRail = !isMobile && collapsed;
    return (
      <aside
        aria-label="Workspace navigation"
        className={cx(
          "flex h-full shrink-0 flex-col justify-between overflow-visible rounded-2xl border border-border-button-white bg-background-secondary-default p-[5px] shadow-sidebar transition-[width] duration-300 ease-in-out",
          isRail ? "w-[56px]" : "w-[220px]",
        )}
      >
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto overflow-x-visible [scrollbar-width:none]">
          {/* Segmented top tabs */}
          {!isRail && (
            <div className="pb-1.5">
              <div className="relative w-full rounded-xl bg-background-tertiary-default p-0.5">
                <div role="tablist" aria-label="Navigation sections" className="relative flex w-full items-center gap-0.5">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={tab === "workspace"}
                    onClick={() => setTab("workspace")}
                    className={cx(
                      "flex h-7 flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-2 text-body-2-medium transition-all duration-200 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                      tab === "workspace"
                        ? "bg-foreground-full text-text-primary shadow-[0_3px_4px_0_rgb(0_0_0/0.04),0_1px_0_0_rgb(0_0_0/0.05)]"
                        : "text-text-secondary hover:bg-background-tertiary-hover/55",
                    )}
                  >
                    <RiHome7Fill className="size-3.5 shrink-0 text-foreground-icon-sidebar-tab" aria-hidden />
                    <span>Workspace</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={tab === "account"}
                    onClick={() => setTab("account")}
                    className={cx(
                      "flex h-7 flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-2 text-body-2-medium transition-all duration-200 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                      tab === "account"
                        ? "bg-foreground-full text-text-primary shadow-[0_3px_4px_0_rgb(0_0_0/0.04),0_1px_0_0_rgb(0_0_0/0.05)]"
                        : "text-text-secondary hover:bg-background-tertiary-hover/55",
                    )}
                  >
                    <RiUser3Fill className="size-3.5 shrink-0 text-foreground-icon-sidebar-tab" aria-hidden />
                    <span>Account</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Brand & collapse row */}
          <div className="flex w-full flex-col px-1.5 pt-1.5">
            <div
              className={cx(
                "flex w-full transition-[gap] duration-300",
                isRail ? "flex-col-reverse items-center justify-center gap-2.5" : "h-8 flex-row items-center justify-between",
              )}
            >
              {!isRail ? (
                <Link to="/user/" className="flex min-w-0 items-center gap-2 rounded-full py-0.5 pe-2 no-underline">
                  <img
                    src="/brand/veritas-mark.png"
                    alt=""
                    width={22}
                    height={22}
                    className="size-[22px] shrink-0 rounded-md object-contain dark:bg-white dark:p-0.5"
                  />
                  <span className="truncate text-body-semibold tracking-[0.06em] text-text-primary uppercase">
                    VERITAS
                  </span>
                </Link>
              ) : (
                <Link to="/user/" aria-label="VERITAS Home" className="flex size-8 items-center justify-center rounded-lg no-underline">
                  <img
                    src="/brand/veritas-mark.png"
                    alt=""
                    width={20}
                    height={20}
                    className="size-5 shrink-0 rounded-md object-contain dark:bg-white dark:p-0.5"
                  />
                </Link>
              )}

              {isMobile ? (
                <button
                  type="button"
                  aria-label="Close navigation"
                  onClick={onCloseMobile}
                  className="inline-flex size-8 cursor-pointer items-center justify-center rounded-lg text-foreground-icon-secondary hover:bg-background-tertiary-default"
                >
                  <RiCloseLine className="size-5" aria-hidden />
                </button>
              ) : (
                <button
                  type="button"
                  aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
                  aria-expanded={!collapsed}
                  onClick={onToggle}
                  className={cx(
                    "relative z-10 flex size-8 cursor-pointer items-center justify-center rounded-lg text-foreground-icon-tertiary transition-colors hover:bg-background-tertiary-default hover:text-foreground-icon-primary",
                  )}
                >
                  <CollapseGlyph className={cx("size-5 transition-transform duration-300", !collapsed && "-scale-x-100")} />
                </button>
              )}
            </div>

            {/* Quick Search Pill */}
            <div className="pt-2">
              {searchOpen && !isRail ? (
                <div className="flex w-full items-center gap-2 rounded-full bg-background-tertiary-default px-2.5 py-1.5 ring-2 ring-inset ring-border-focus-ring">
                  <RiSearchLine className="size-4 shrink-0 text-foreground-icon-secondary" aria-hidden />
                  <input
                    ref={searchInputRef}
                    type="search"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Jump to page…"
                    aria-label="Filter navigation"
                    className="min-w-0 flex-1 border-0 bg-transparent text-body-medium text-text-primary outline-none placeholder:text-text-tertiary"
                  />
                  <button
                    type="button"
                    aria-label="Clear quick search"
                    onClick={() => {
                      setQuery("");
                      setSearchOpen(false);
                    }}
                    className="inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded-full bg-background-tertiary-hover text-foreground-icon-secondary"
                  >
                    <RiCloseLine className="size-3" aria-hidden />
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  aria-label="Quick Search"
                  title={isRail ? "Quick Search (⌘L)" : undefined}
                  onClick={() => {
                    if (isRail) onToggle();
                    setSearchOpen(true);
                  }}
                  className={cx(
                    "flex cursor-pointer items-center gap-2 rounded-lg bg-background-tertiary-default text-text-secondary transition-colors hover:bg-background-tertiary-hover/70",
                    isRail ? "size-8 justify-center p-0" : "h-8 w-full justify-between px-2.5 py-1.5",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <RiSearchLine className="size-4 shrink-0 text-foreground-icon-secondary" aria-hidden />
                    {!isRail && <span className="text-body-2-medium whitespace-nowrap">Quick Search</span>}
                  </span>
                  {!isRail && <Kbd>⌘L</Kbd>}
                </button>
              )}
            </div>

            {/* Nav links */}
            <nav className="mt-2 flex w-full flex-col gap-0.5">
              {visibleEntries.length === 0 ? (
                <p className="px-2 py-1.5 text-body-2-regular text-text-tertiary">No matches</p>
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
                        "flex items-center justify-between overflow-hidden rounded-lg no-underline transition-[width,background-color] duration-200",
                        isRail ? "size-8 justify-center p-0" : "h-8 w-full px-2 py-1.5",
                        item.active
                          ? "bg-linear-to-b from-accent-500 to-accent-600 text-white shadow-nav-selected"
                          : "text-text-secondary hover:bg-background-secondary-hover hover:text-text-primary",
                      )}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <Icon
                          className={cx(
                            "size-4 shrink-0",
                            item.active ? "text-white" : "text-foreground-icon-secondary",
                          )}
                          aria-hidden
                        />
                        {!isRail && (
                          <span className={cx("text-body-medium whitespace-nowrap", item.active ? "text-white" : "text-text-secondary")}>
                            {item.label}
                          </span>
                        )}
                      </span>
                    </Link>
                  );
                })
              )}
            </nav>
          </div>
        </div>

        {/* Bottom pinned utility & user switcher */}
        <div className="flex w-full shrink-0 flex-col gap-1.5 p-1">
          <div className={cx("flex items-center", isRail ? "justify-center" : "justify-between rounded-lg px-2 py-0.5")}>
            {!isRail && <span className="text-caption-1-medium text-text-tertiary">Appearance</span>}
            <ThemeToggle collapsed={isRail} appearance="sidebar-segmented" />
          </div>

          <div className="relative" ref={wrapRef}>
            {menuOpen && (
              <div
                role="menu"
                aria-label="Account"
                className={cx(
                  "absolute z-[120] min-w-[220px] rounded-2xl border border-border-button-default bg-background-primary-default p-1.5 shadow-dropdown",
                  isRail ? "bottom-0 start-[calc(100%+10px)]" : "inset-x-0 bottom-[calc(100%+8px)]",
                )}
              >
                <div className="flex items-center gap-2.5 rounded-xl p-2">
                  <span className="inline-flex size-8 shrink-0 items-center justify-center overflow-hidden rounded-full bg-avatar-neutral-background">
                    {user.avatar ? (
                      <img src={avatarUrl(user.avatar)} alt="" className="size-full object-cover" />
                    ) : (
                      <span className="text-caption-1-semibold text-text-primary">
                        {initialsFromName(user.display_name)}
                      </span>
                    )}
                  </span>
                  <div className="flex min-w-0 flex-col">
                    <span className="truncate text-body-medium text-text-primary">{handle}</span>
                    <span className="truncate text-caption-1-regular text-text-secondary">{user.email}</span>
                  </div>
                </div>
                <div className="my-1 h-px bg-separator-border" />
                <Link
                  to="/user/profile"
                  role="menuitem"
                  onClick={() => setMenuOpen(false)}
                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-body-medium text-text-primary no-underline hover:bg-dropdown-item-hover-background"
                >
                  <RiUserSmileLine className="size-4 text-foreground-icon-secondary" aria-hidden />
                  Profile
                </Link>
                <Link
                  to="/user/settings"
                  role="menuitem"
                  onClick={() => setMenuOpen(false)}
                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-body-medium text-text-primary no-underline hover:bg-dropdown-item-hover-background"
                >
                  <RiSettings4Line className="size-4 text-foreground-icon-secondary" aria-hidden />
                  Settings
                </Link>
                <div className="my-1 h-px bg-separator-border" />
                <button
                  type="button"
                  role="menuitem"
                  onClick={onLogout}
                  className="flex w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-start text-body-medium text-text-error-primary hover:bg-background-tertiary-error"
                >
                  <RiLogoutBoxRLine className="size-4" aria-hidden />
                  Log out
                </button>
              </div>
            )}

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
                "flex cursor-pointer items-center overflow-hidden rounded-lg border-2 border-transparent bg-background-tertiary-default/80 transition-[width,background-color,border-color,padding] duration-200 outline-none hover:border-border-button-hover focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                isRail ? "size-8 justify-center p-0" : "w-full justify-between py-1 pe-2 ps-1.5",
              )}
            >
              <span className="flex min-w-0 items-center gap-2">
                <span className="inline-flex size-7 shrink-0 items-center justify-center overflow-hidden rounded-full bg-blue-300 text-caption-1-semibold text-blue-900">
                  {user.avatar ? (
                    <img src={avatarUrl(user.avatar)} alt="" className="size-full object-cover" />
                  ) : (
                    initialsFromName(user.display_name)
                  )}
                </span>
                {!isRail && (
                  <span className="flex min-w-0 flex-col items-start">
                    <span className="max-w-[116px] truncate text-body-medium text-text-primary">{handle}</span>
                    <span className="text-caption-1-regular text-text-secondary">Workspace</span>
                  </span>
                )}
              </span>
              {!isRail && <RiArrowUpDownLine className="size-4 shrink-0 text-text-secondary" aria-hidden />}
            </button>
          </div>
        </div>
      </aside>
    );
  };

  return (
    <>
      {/* Desktop sticky floating sidebar */}
      <div className="sticky top-3 z-30 hidden h-[calc(100vh-24px)] shrink-0 py-0 ps-3 lg:block">
        {renderSidebarBody(false)}
      </div>

      {/* Mobile slide-in drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Workspace navigation">
          <button
            type="button"
            aria-label="Close navigation overlay"
            onClick={onCloseMobile}
            className="fixed inset-0 bg-black/30 backdrop-blur-[2px]"
          />
          <div className="relative z-10 h-full p-2.5">{renderSidebarBody(true)}</div>
        </div>
      )}
    </>
  );
}
