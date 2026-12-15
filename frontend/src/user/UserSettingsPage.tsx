import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useOutletContext } from "react-router-dom";
import {
  RiArrowRightUpLine,
  RiCalendarCheckLine,
  RiCheckLine,
  RiComputerLine,
  RiGithubFill,
  RiLayoutLeft2Line,
  RiMoonLine,
  RiNotification3Line,
  RiPaletteLine,
  RiRefreshLine,
  RiShieldKeyholeLine,
  RiSideBarLine,
  RiSparklingLine,
  RiSunLine,
  RiUser3Line,
} from "@remixicon/react";
import { cx } from "@/utils/cx";
import { BuiButton, BuiButtonLink } from "../components/boardui/Button";
import { Chip, StatusDot } from "../components/boardui/Chip";
import { BuiPageHeader, BuiSearchPill } from "../components/boardui/MarketingWidgets";
import { BuiSwitch } from "../components/boardui/Switch";
import { api, type User } from "../lib/api";
import { avatarUrl, formatStatus } from "../lib/avatars";
import { readNavCollapsed, subscribeNavCollapsed, writeNavCollapsed } from "../lib/navPreference";
import {
  readPreferences,
  resetPreferences,
  writePreferences,
  type UserPreferences,
} from "../lib/preferences";
import {
  applyThemeWithTransition,
  cycleTheme,
  themeLabel,
  useThemeMode,
  useThemePreference,
  type ThemeId,
} from "../lib/theme";
import { formatLocalDateTime } from "../lib/time";
import type { GitHubStatus } from "../lib/workspace";

type ShellContext = {
  user: User;
  onOpenMobileNav?: () => void;
};

type SettingsTab = "all" | "appearance" | "notifications" | "integrations";

const THEME_CARDS: {
  mode: ThemeId;
  label: string;
  hint: string;
  Icon: typeof RiComputerLine;
}[] = [
  { mode: "system", label: "System", hint: "Follow device appearance", Icon: RiComputerLine },
  { mode: "light", label: "Light", hint: "High-contrast white canvas", Icon: RiSunLine },
  { mode: "dark", label: "Dark", hint: "Low-glare dark workspace", Icon: RiMoonLine },
];

function ThemeWireframe({ mode }: { mode: ThemeId }) {
  if (mode === "light") {
    return (
      <div className="relative h-16 w-full overflow-hidden rounded-lg border border-neutral-200 bg-white p-2 shadow-2xs" aria-hidden="true">
        <div className="flex h-full gap-1.5">
          <div className="w-6 rounded bg-neutral-100 p-1 flex flex-col gap-1">
            <span className="h-1.5 w-full rounded-sm bg-blue-500" />
            <span className="h-1 w-3/4 rounded-sm bg-neutral-300" />
            <span className="h-1 w-4/5 rounded-sm bg-neutral-200" />
          </div>
          <div className="flex-1 flex flex-col gap-1.5">
            <div className="h-2.5 w-1/2 rounded-sm bg-neutral-900/80" />
            <div className="grid grid-cols-2 gap-1 flex-1">
              <div className="rounded bg-neutral-100 border border-neutral-200/80" />
              <div className="rounded bg-neutral-100 border border-neutral-200/80" />
            </div>
          </div>
        </div>
      </div>
    );
  }
  if (mode === "dark") {
    return (
      <div className="relative h-16 w-full overflow-hidden rounded-lg border border-neutral-800 bg-[#121212] p-2 shadow-2xs" aria-hidden="true">
        <div className="flex h-full gap-1.5">
          <div className="w-6 rounded bg-[#1a1a1a] p-1 flex flex-col gap-1">
            <span className="h-1.5 w-full rounded-sm bg-blue-500" />
            <span className="h-1 w-3/4 rounded-sm bg-neutral-700" />
            <span className="h-1 w-4/5 rounded-sm bg-neutral-800" />
          </div>
          <div className="flex-1 flex flex-col gap-1.5">
            <div className="h-2.5 w-1/2 rounded-sm bg-neutral-100/85" />
            <div className="grid grid-cols-2 gap-1 flex-1">
              <div className="rounded bg-[#1a1a1a] border border-neutral-800" />
              <div className="rounded bg-[#1a1a1a] border border-neutral-800" />
            </div>
          </div>
        </div>
      </div>
    );
  }
  return (
    <div className="relative h-16 w-full overflow-hidden rounded-lg border border-separator-border bg-white shadow-2xs" aria-hidden="true">
      <div className="grid h-full grid-cols-2">
        <div className="bg-white p-2 flex flex-col gap-1.5 border-r border-neutral-200">
          <div className="h-2 w-3/4 rounded-sm bg-neutral-900/80" />
          <div className="flex-1 rounded bg-neutral-100 border border-neutral-200" />
        </div>
        <div className="bg-[#121212] p-2 flex flex-col gap-1.5">
          <div className="h-2 w-3/4 rounded-sm bg-neutral-100/85" />
          <div className="flex-1 rounded bg-[#1b1b1b] border border-neutral-800" />
        </div>
      </div>
    </div>
  );
}

/** User workspace settings — self-contained inside /user/. */
export function UserSettingsPage() {
  const outlet = useOutletContext<ShellContext | null>();
  const user = outlet?.user;

  const themePreference = useThemePreference();
  const resolvedTheme = useThemeMode();
  const [navCollapsed, setNavCollapsed] = useState<boolean>(() => readNavCollapsed("user"));
  const [prefs, setPrefs] = useState<UserPreferences>(() => readPreferences());
  const [saved, setSaved] = useState(false);
  const savedTimerRef = useRef<number | null>(null);

  const [activeTab, setActiveTab] = useState<SettingsTab>("all");
  const [query, setQuery] = useState("");

  const [gh, setGh] = useState<GitHubStatus | null>(null);
  const [ghLoading, setGhLoading] = useState(true);
  const [ghError, setGhError] = useState<string | null>(null);
  const [ghBusy, setGhBusy] = useState(false);

  const flashSaved = useCallback(() => {
    setSaved(true);
    if (savedTimerRef.current) window.clearTimeout(savedTimerRef.current);
    savedTimerRef.current = window.setTimeout(() => setSaved(false), 1600);
  }, []);

  useEffect(() => {
    return () => {
      if (savedTimerRef.current) window.clearTimeout(savedTimerRef.current);
    };
  }, []);

  useEffect(() => {
    return subscribeNavCollapsed("user", setNavCollapsed);
  }, []);

  const loadGithub = useCallback(async () => {
    setGhLoading(true);
    setGhError(null);
    try {
      const status = await api<GitHubStatus>("/workspace/github/status");
      setGh(status);
    } catch (err) {
      setGhError((err as Error).message);
    } finally {
      setGhLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    api<GitHubStatus>("/workspace/github/status")
      .then((status) => {
        if (active) setGh(status);
      })
      .catch((err: Error) => {
        if (active) setGhError(err.message);
      })
      .finally(() => {
        if (active) setGhLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  function patchPrefs(partial: Partial<UserPreferences>) {
    const next = { ...prefs, ...partial };
    setPrefs(next);
    writePreferences(next);
    flashSaved();
  }

  function handleSidebarMode(collapsed: boolean) {
    setNavCollapsed(collapsed);
    writeNavCollapsed("user", collapsed);
    flashSaved();
  }

  function handleResetDefaults() {
    const next = resetPreferences();
    setPrefs(next);
    setNavCollapsed(false);
    writeNavCollapsed("user", false);
    void applyThemeWithTransition("system").catch(() => {
      cycleTheme(themePreference);
    });
    flashSaved();
  }

  async function handleDisconnectGithub() {
    setGhBusy(true);
    setGhError(null);
    try {
      await api("/workspace/github/disconnect", { method: "POST" });
      await loadGithub();
      flashSaved();
    } catch (err) {
      setGhError((err as Error).message);
    } finally {
      setGhBusy(false);
    }
  }

  const enabledAlertsCount = useMemo(
    () => [prefs.emailSecurityAlerts, prefs.emailProductUpdates, prefs.emailWeeklyDigest].filter(Boolean).length,
    [prefs],
  );

  const q = query.trim().toLowerCase();
  const matches = (keywords: string) => !q || keywords.toLowerCase().includes(q);

  const showAppearance =
    (activeTab === "all" || activeTab === "appearance") &&
    matches("appearance theme dark light system sidebar rail layout compact expanded");
  const showNotifications =
    (activeTab === "all" || activeTab === "notifications") &&
    matches("notifications email security alerts product updates weekly digest");
  const showIntegrations =
    (activeTab === "all" || activeTab === "integrations") &&
    matches("github oauth repositories connect integration token reauth");

  const hasVisibleSections = showAppearance || showNotifications || showIntegrations;

  return (
    <main className="admin-main">
      <div className="flex w-full flex-col gap-4">
        <BuiPageHeader
          title="Settings"
          subtitle="Workspace appearance, navigation density, alerts, and GitHub access."
          onOpenMobileNav={outlet?.onOpenMobileNav}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {saved ? (
                <Chip variant="bold" color="lime" role="status" className="gap-1">
                  <RiCheckLine className="inline size-3.5 mr-0.5" aria-hidden />
                  Saved
                </Chip>
              ) : null}
              <BuiButton type="button" variant="secondary" leadingIcon={RiRefreshLine} onClick={handleResetDefaults}>
                Reset defaults
              </BuiButton>
            </div>
          }
        />

        {/* Category Filter + Quick Search */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="admin-tabs-bar" role="tablist" aria-label="Settings sections">
            {(
              [
                { key: "all", label: "All", count: 3 },
                { key: "appearance", label: "Appearance" },
                { key: "notifications", label: "Notifications", count: enabledAlertsCount },
                { key: "integrations", label: "GitHub" },
              ] as const
            ).map((tab) => {
              const active = activeTab === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setActiveTab(tab.key)}
                  className={cx("admin-tab-pill", active && "active")}
                >
                  <span>{tab.label}</span>
                  {"count" in tab && typeof tab.count === "number" ? (
                    <span className="admin-tab-count">{tab.count}</span>
                  ) : null}
                </button>
              );
            })}
          </div>

          <BuiSearchPill
            value={query}
            onChange={setQuery}
            placeholder="Filter settings…"
            ariaLabel="Filter settings"
          />
        </div>

        {/* Asymmetric Workbench Grid */}
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[320px_minmax(0,1fr)] xl:items-start">
          {/* Left Sticky Context & Live Preview Rail */}
          <aside className="flex flex-col gap-3 xl:sticky xl:top-5">
            <section className="flex flex-col gap-3 rounded-xl border border-separator-border bg-background-secondary-default p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-body-semibold text-text-primary">Workspace preview</span>
                <Chip variant="caption" color={resolvedTheme === "dark" ? "purple" : "blue"}>
                  {resolvedTheme === "dark" ? "Dark" : "Light"}
                </Chip>
              </div>

              {/* Miniature live console reflecting theme + sidebar layout */}
              <div
                className="flex h-36 w-full overflow-hidden rounded-lg border border-separator-border bg-background-full p-2 gap-2 shadow-2xs transition-all duration-200"
                aria-hidden="true"
              >
                <div
                  className={cx(
                    "flex shrink-0 flex-col justify-between rounded-md border border-separator-border bg-background-secondary-default p-1.5 transition-all duration-200",
                    navCollapsed ? "w-7 items-center" : "w-20",
                  )}
                >
                  <div className="flex flex-col gap-1.5 w-full">
                    <div className={cx("flex items-center gap-1.5", navCollapsed && "justify-center")}>
                      <span className="size-3 rounded-sm bg-accent-500 shrink-0" />
                      {!navCollapsed ? <span className="h-2 w-10 rounded-sm bg-text-primary/75" /> : null}
                    </div>
                    <div className="mt-1 flex flex-col gap-1">
                      <span className={cx("h-2.5 rounded bg-accent-500/85", navCollapsed ? "w-4 mx-auto" : "w-full")} />
                      <span className={cx("h-2 rounded bg-background-tertiary-default", navCollapsed ? "w-4 mx-auto" : "w-4/5")} />
                      <span className={cx("h-2 rounded bg-background-tertiary-default", navCollapsed ? "w-4 mx-auto" : "w-3/4")} />
                    </div>
                  </div>
                  <span className={cx("h-3 rounded-full bg-background-tertiary-default", navCollapsed ? "w-3" : "w-full")} />
                </div>

                <div className="flex min-w-0 flex-1 flex-col gap-2 py-0.5">
                  <div className="flex items-center justify-between">
                    <span className="h-2.5 w-16 rounded-sm bg-text-primary/80" />
                    <span className="h-2 w-8 rounded-full bg-accent-500/35" />
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <div className="h-9 rounded-md border border-separator-border bg-background-secondary-default p-1.5 flex flex-col justify-between">
                      <span className="h-1.5 w-8 rounded-sm bg-text-tertiary/60" />
                      <span className="h-2.5 w-6 rounded-sm bg-text-primary/80" />
                    </div>
                    <div className="h-9 rounded-md border border-separator-border bg-background-secondary-default p-1.5 flex flex-col justify-between">
                      <span className="h-1.5 w-9 rounded-sm bg-text-tertiary/60" />
                      <span className="h-2.5 w-7 rounded-sm bg-accent-500/85" />
                    </div>
                  </div>
                  <div className="flex-1 rounded-md border border-separator-border bg-background-primary-default p-1.5 flex flex-col justify-center gap-1">
                    <span className="h-1.5 w-full rounded-sm bg-background-tertiary-default" />
                    <span className="h-1.5 w-3/4 rounded-sm bg-background-tertiary-default" />
                  </div>
                </div>
              </div>

              {/* 3 summary sub-tiles */}
              <div className="grid grid-cols-3 gap-1.5">
                <div className="flex flex-col gap-0.5 rounded-lg border border-separator-border/70 bg-background-inner-default px-2.5 py-1.5 shadow-2xs">
                  <span className="text-caption-1-regular text-text-tertiary">Theme</span>
                  <span className="truncate text-body-2-medium text-text-primary">{themeLabel(themePreference)}</span>
                </div>
                <div className="flex flex-col gap-0.5 rounded-lg border border-separator-border/70 bg-background-inner-default px-2.5 py-1.5 shadow-2xs">
                  <span className="text-caption-1-regular text-text-tertiary">Sidebar</span>
                  <span className="truncate text-body-2-medium text-text-primary">
                    {navCollapsed ? "Rail" : "Expanded"}
                  </span>
                </div>
                <div className="flex flex-col gap-0.5 rounded-lg border border-separator-border/70 bg-background-inner-default px-2.5 py-1.5 shadow-2xs">
                  <span className="text-caption-1-regular text-text-tertiary">Alerts</span>
                  <span className="truncate text-body-2-medium text-text-primary tabular-nums">
                    {enabledAlertsCount}/3 on
                  </span>
                </div>
              </div>
            </section>

            {/* Account Summary */}
            {user ? (
              <section className="flex flex-col gap-3 rounded-xl border border-separator-border bg-background-secondary-default p-3.5">
                <div className="flex items-center gap-3">
                  <img
                    src={avatarUrl(user.avatar)}
                    alt=""
                    width={40}
                    height={40}
                    className="size-10 shrink-0 rounded-full border border-separator-border bg-background-primary-default object-cover"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <p className="m-0 truncate text-body-semibold text-text-primary">{user.display_name}</p>
                      <Chip variant="caption" color="lime">
                        {formatStatus(user.status)}
                      </Chip>
                    </div>
                    <p className="m-0 truncate text-body-2-regular text-text-secondary">
                      {user.username ? `@${user.username}` : user.email}
                    </p>
                  </div>
                </div>
                <div className="flex items-center justify-between gap-2 border-t border-separator-border/70 pt-2.5">
                  <span className="truncate text-caption-1-regular text-text-tertiary">{user.email}</span>
                  <BuiButtonLink
                    to="/user/profile"
                    variant="secondary"
                    size="small"
                    leadingIcon={RiUser3Line}
                    trailingIcon={RiArrowRightUpLine}
                  >
                    Profile
                  </BuiButtonLink>
                </div>
              </section>
            ) : null}
          </aside>

          {/* Right Organized Settings Modules */}
          <div className="flex min-w-0 flex-col gap-4">
            {!hasVisibleSections ? (
              <div className="empty-state flex flex-col items-center justify-center gap-2 text-center">
                <p className="m-0 text-body-semibold text-text-primary">No matching settings</p>
                <p className="m-0 text-body-2-regular text-text-secondary">
                  No controls matched “{query}”.
                </p>
                <BuiButton
                  type="button"
                  variant="secondary"
                  size="small"
                  onClick={() => {
                    setQuery("");
                    setActiveTab("all");
                  }}
                >
                  Clear filter
                </BuiButton>
              </div>
            ) : null}

            {/* 1. Appearance & Navigation Density */}
            {showAppearance ? (
              <section className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default">
                <div className="flex items-center justify-between gap-3 border-b border-separator-border bg-background-secondary-default px-4 py-3">
                  <div className="flex items-center gap-2.5">
                    <span className="flex size-7 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-stat-card-icon-background">
                      <RiPaletteLine className="size-4 text-accent-500" aria-hidden />
                    </span>
                    <div>
                      <h2 className="m-0 text-body-semibold text-text-primary">Appearance & layout</h2>
                      <p className="m-0 text-body-2-regular text-text-secondary">
                        Theme polarity and sidebar width for your workspace.
                      </p>
                    </div>
                  </div>
                </div>

                <div className="divide-y divide-separator-border">
                  {/* Theme Cards with Wireframe Thumbnails */}
                  <div className="flex flex-col gap-3 p-4">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="m-0 text-body-medium text-text-primary">Color theme</p>
                        <p className="m-0 text-body-2-regular text-text-secondary">
                          Choose System default, Light, or Dark mode.
                        </p>
                      </div>
                      <Chip variant="caption" color="neutral">
                        {themeLabel(themePreference)}
                      </Chip>
                    </div>

                    <div role="radiogroup" aria-label="Color theme" className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                      {THEME_CARDS.map(({ mode, label, hint, Icon }) => {
                        const selected = themePreference === mode;
                        return (
                          <button
                            key={mode}
                            type="button"
                            role="radio"
                            aria-checked={selected}
                            onClick={(e) => {
                              if (selected) return;
                              const origin =
                                e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
                              void applyThemeWithTransition(mode, { origin, element: e.currentTarget }).then(flashSaved);
                            }}
                            className={cx(
                              "flex cursor-pointer flex-col gap-2.5 rounded-xl border p-2.5 text-left transition-all duration-150 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                              selected
                                ? "border-accent-500 bg-accent-500/5 shadow-xs"
                                : "border-separator-border bg-background-secondary-default/45 hover:border-border-button-hover hover:bg-background-secondary-default",
                            )}
                          >
                            <ThemeWireframe mode={mode} />
                            <div className="flex items-center justify-between gap-2 px-0.5">
                              <div className="min-w-0">
                                <p className="m-0 flex items-center gap-1.5 text-body-medium text-text-primary">
                                  <Icon className="size-3.5 text-foreground-icon-secondary" aria-hidden />
                                  <span>{label}</span>
                                </p>
                                <p className="m-0 truncate text-caption-1-regular text-text-tertiary">{hint}</p>
                              </div>
                              <span
                                className={cx(
                                  "flex size-4 shrink-0 items-center justify-center rounded-full border",
                                  selected
                                    ? "border-accent-500 bg-accent-500 text-white"
                                    : "border-border-checkbox-default bg-background-primary-default",
                                )}
                                aria-hidden="true"
                              >
                                {selected ? <RiCheckLine className="size-3" /> : null}
                              </span>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Sidebar Density Selector */}
                  <div className="flex flex-col gap-3 p-4">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="m-0 text-body-medium text-text-primary">Sidebar layout</p>
                        <p className="m-0 text-body-2-regular text-text-secondary">
                          Switch between labeled navigation or a compact icon rail.
                        </p>
                      </div>
                      <Chip variant="caption" color="neutral">
                        {navCollapsed ? "56px rail" : "220px expanded"}
                      </Chip>
                    </div>

                    <div role="radiogroup" aria-label="Sidebar layout" className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      {[
                        {
                          collapsed: false,
                          title: "Expanded sidebar",
                          desc: "Full labels and quick search bar",
                          Icon: RiLayoutLeft2Line,
                        },
                        {
                          collapsed: true,
                          title: "Compact rail",
                          desc: "Icon-only rail for wider tables",
                          Icon: RiSideBarLine,
                        },
                      ].map((opt) => {
                        const selected = navCollapsed === opt.collapsed;
                        const Icon = opt.Icon;
                        return (
                          <button
                            key={opt.title}
                            type="button"
                            role="radio"
                            aria-checked={selected}
                            onClick={() => handleSidebarMode(opt.collapsed)}
                            className={cx(
                              "flex cursor-pointer items-center justify-between gap-3 rounded-xl border px-3 py-2.5 text-left transition-all duration-150 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                              selected
                                ? "border-accent-500 bg-accent-500/5 shadow-xs"
                                : "border-separator-border bg-background-secondary-default/45 hover:border-border-button-hover hover:bg-background-secondary-default",
                            )}
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <span
                                className={cx(
                                  "flex size-8 shrink-0 items-center justify-center rounded-lg border",
                                  selected
                                    ? "border-accent-500/30 bg-accent-500 text-white"
                                    : "border-separator-border bg-background-primary-default text-foreground-icon-secondary",
                                )}
                              >
                                <Icon className="size-4" aria-hidden />
                              </span>
                              <div className="min-w-0">
                                <p className="m-0 text-body-medium text-text-primary">{opt.title}</p>
                                <p className="m-0 truncate text-caption-1-regular text-text-tertiary">{opt.desc}</p>
                              </div>
                            </div>
                            <span
                              className={cx(
                                "flex size-4 shrink-0 items-center justify-center rounded-full border",
                                selected
                                  ? "border-accent-500 bg-accent-500 text-white"
                                  : "border-border-checkbox-default bg-background-primary-default",
                              )}
                              aria-hidden="true"
                            >
                              {selected ? <RiCheckLine className="size-3" /> : null}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </section>
            ) : null}

            {/* 2. Email Notifications */}
            {showNotifications ? (
              <section className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-separator-border bg-background-secondary-default px-4 py-3">
                  <div className="flex items-center gap-2.5">
                    <span className="flex size-7 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-stat-card-icon-background">
                      <RiNotification3Line className="size-4 text-accent-500" aria-hidden />
                    </span>
                    <div>
                      <h2 className="m-0 text-body-semibold text-text-primary">Email notifications</h2>
                      <p className="m-0 text-body-2-regular text-text-secondary">
                        Choose which account and workspace messages are delivered.
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5">
                    <BuiButton
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() =>
                        patchPrefs({
                          emailSecurityAlerts: true,
                          emailProductUpdates: false,
                          emailWeeklyDigest: false,
                        })
                      }
                    >
                      Security only
                    </BuiButton>
                    <BuiButton
                      type="button"
                      variant="secondary"
                      size="xs"
                      onClick={() =>
                        patchPrefs({
                          emailSecurityAlerts: true,
                          emailProductUpdates: true,
                          emailWeeklyDigest: true,
                        })
                      }
                    >
                      Enable all
                    </BuiButton>
                  </div>
                </div>

                <div className="divide-y divide-separator-border">
                  {[
                    {
                      key: "emailSecurityAlerts" as const,
                      title: "Security alerts",
                      desc: "Sign-in events, password resets, and account status notices.",
                      Icon: RiShieldKeyholeLine,
                    },
                    {
                      key: "emailProductUpdates" as const,
                      title: "Product updates",
                      desc: "New scan capabilities and workspace improvements.",
                      Icon: RiSparklingLine,
                    },
                    {
                      key: "emailWeeklyDigest" as const,
                      title: "Weekly digest",
                      desc: "Weekly summary of repository scans and finding totals.",
                      Icon: RiCalendarCheckLine,
                    },
                  ].map((item) => {
                    const checked = prefs[item.key];
                    const Icon = item.Icon;
                    const labelId = `user-pref-${item.key}`;
                    return (
                      <div key={item.key} className="flex items-center justify-between gap-4 px-4 py-3.5">
                        <div className="flex min-w-0 items-start gap-3">
                          <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-background-secondary-default text-foreground-icon-secondary">
                            <Icon className="size-4" aria-hidden />
                          </span>
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span id={labelId} className="text-body-medium text-text-primary">
                                {item.title}
                              </span>
                              <Chip variant="caption" color={checked ? "lime" : "neutral"}>
                                {checked ? "On" : "Off"}
                              </Chip>
                            </div>
                            <p className="m-0 mt-0.5 text-body-2-regular text-text-secondary">{item.desc}</p>
                          </div>
                        </div>

                        <BuiSwitch
                          checked={checked}
                          onChange={(next) => patchPrefs({ [item.key]: next })}
                          ariaLabelledBy={labelId}
                        />
                      </div>
                    );
                  })}
                </div>
              </section>
            ) : null}

            {/* 3. GitHub OAuth Integration */}
            {showIntegrations ? (
              <section className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-separator-border bg-background-secondary-default px-4 py-3">
                  <div className="flex items-center gap-2.5">
                    <span className="flex size-7 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-stat-card-icon-background">
                      <RiGithubFill className="size-4 text-text-primary" aria-hidden />
                    </span>
                    <div>
                      <h2 className="m-0 text-body-semibold text-text-primary">GitHub integration</h2>
                      <p className="m-0 text-body-2-regular text-text-secondary">
                        OAuth token used to list and clone repositories you own.
                      </p>
                    </div>
                  </div>
                  {ghLoading ? (
                    <Chip variant="caption" color="neutral">
                      Checking…
                    </Chip>
                  ) : !gh?.configured ? (
                    <StatusDot tone="rose" label="Not configured" />
                  ) : gh.needs_reauth ? (
                    <StatusDot tone="yellow" label="Needs reauth" />
                  ) : gh.connected ? (
                    <StatusDot tone="green" label="Connected" />
                  ) : (
                    <StatusDot tone="neutral" label="Not connected" />
                  )}
                </div>

                <div className="flex flex-col gap-3 p-4">
                  {ghError ? (
                    <div className="notice error !m-0" role="alert">
                      {ghError}
                    </div>
                  ) : null}

                  {ghLoading ? (
                    <p className="m-0 text-body-2-regular text-text-secondary">Loading GitHub status…</p>
                  ) : !gh?.configured ? (
                    <p className="m-0 text-body-2-regular text-text-secondary">
                      GitHub OAuth is not configured on this server. Contact an administrator to enable repository linking.
                    </p>
                  ) : gh.connected ? (
                    <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-separator-border bg-background-secondary-default/60 p-3.5">
                      <div className="flex min-w-0 items-center gap-3">
                        {gh.avatar_url ? (
                          <img
                            src={gh.avatar_url}
                            alt=""
                            width={38}
                            height={38}
                            className="size-9.5 shrink-0 rounded-full border border-separator-border object-cover"
                          />
                        ) : (
                          <span className="flex size-9.5 shrink-0 items-center justify-center rounded-full border border-separator-border bg-background-primary-default">
                            <RiGithubFill className="size-5 text-text-primary" aria-hidden />
                          </span>
                        )}
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-body-semibold text-text-primary">
                              @{gh.github_login || "github"}
                            </span>
                            {gh.needs_reauth ? (
                              <Chip variant="caption" color="yellow">
                                Reauthorization required
                              </Chip>
                            ) : null}
                          </div>
                          <p className="m-0 text-caption-1-regular text-text-secondary">
                            {gh.connected_at ? `Connected ${formatLocalDateTime(gh.connected_at)}` : "Active OAuth token"}
                            {gh.scopes ? ` · Scopes: ${gh.scopes}` : ""}
                          </p>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {gh.needs_reauth ? (
                          <BuiButton
                            type="button"
                            variant="primary"
                            size="small"
                            leadingIcon={RiGithubFill}
                            onClick={() => {
                              window.location.href = "/workspace/github/authorize";
                            }}
                          >
                            Reconnect
                          </BuiButton>
                        ) : (
                          <BuiButtonLink to="/user/projects/new" variant="secondary" size="small" trailingIcon={RiArrowRightUpLine}>
                            New project
                          </BuiButtonLink>
                        )}
                        <BuiButton
                          type="button"
                          variant="danger"
                          size="small"
                          disabled={ghBusy}
                          onClick={() => void handleDisconnectGithub()}
                        >
                          {ghBusy ? "Disconnecting…" : "Disconnect"}
                        </BuiButton>
                      </div>
                    </div>
                  ) : (
                    <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-dashed border-separator-border bg-background-secondary-default/40 p-4">
                      <div>
                        <p className="m-0 text-body-medium text-text-primary">No GitHub account linked</p>
                        <p className="m-0 mt-0.5 text-body-2-regular text-text-secondary">
                          Authorize read access to import and scan your repositories.
                        </p>
                      </div>
                      <BuiButton
                        type="button"
                        variant="primary"
                        size="medium"
                        leadingIcon={RiGithubFill}
                        onClick={() => {
                          window.location.href = "/workspace/github/authorize";
                        }}
                      >
                        Connect GitHub
                      </BuiButton>
                    </div>
                  )}
                </div>
              </section>
            ) : null}
          </div>
        </div>
      </div>
    </main>
  );
}
