import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useOutletContext } from "react-router-dom";
import {
  RiArrowRightUpLine,
  RiCalendarCheckLine,
  RiCheckLine,
  RiComputerLine,
  RiLayoutLeft2Line,
  RiMoonLine,
  RiNotification3Line,
  RiPaletteLine,
  RiRefreshLine,
  RiShieldCheckLine,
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

type ShellContext = {
  user: User;
  onOpenMobileNav?: () => void;
};

type AdminSettingsTab = "all" | "appearance" | "governance" | "notifications";

const THEME_CARDS: {
  mode: ThemeId;
  label: string;
  hint: string;
  Icon: typeof RiComputerLine;
}[] = [
  { mode: "system", label: "System", hint: "Follow device appearance", Icon: RiComputerLine },
  { mode: "light", label: "Light", hint: "High-contrast white canvas", Icon: RiSunLine },
  { mode: "dark", label: "Dark", hint: "Low-glare dark console", Icon: RiMoonLine },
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

/** Admin console settings — self-contained inside /admin/. */
export function AdminSettingsPage() {
  const outlet = useOutletContext<ShellContext | null>();
  const user = outlet?.user;

  const themePreference = useThemePreference();
  const resolvedTheme = useThemeMode();
  const [navCollapsed, setNavCollapsed] = useState<boolean>(() => readNavCollapsed("admin"));
  const [prefs, setPrefs] = useState<UserPreferences>(() => readPreferences());
  const [saved, setSaved] = useState(false);
  const savedTimerRef = useRef<number | null>(null);

  const [activeTab, setActiveTab] = useState<AdminSettingsTab>("all");
  const [query, setQuery] = useState("");

  const [autoApprove, setAutoApprove] = useState(false);
  const [govLoading, setGovLoading] = useState(true);
  const [govBusy, setGovBusy] = useState(false);
  const [govError, setGovError] = useState<string | null>(null);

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
    return subscribeNavCollapsed("admin", setNavCollapsed);
  }, []);

  useEffect(() => {
    let active = true;
    api<{ auto_approve_on_signup: boolean }>("/admin/settings")
      .then((res) => {
        if (!active) return;
        setAutoApprove(Boolean(res.auto_approve_on_signup));
      })
      .catch((err: Error) => {
        if (active) setGovError(err.message);
      })
      .finally(() => {
        if (active) setGovLoading(false);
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
    writeNavCollapsed("admin", collapsed);
    flashSaved();
  }

  function handleResetPreferences() {
    const next = resetPreferences();
    setPrefs(next);
    setNavCollapsed(false);
    writeNavCollapsed("admin", false);
    void applyThemeWithTransition("system").catch(() => {
      cycleTheme(themePreference);
    });
    flashSaved();
  }

  async function handleToggleAutoApprove(next: boolean) {
    setGovBusy(true);
    setGovError(null);
    try {
      const res = await api<{ auto_approve_on_signup: boolean }>("/admin/settings", {
        method: "PATCH",
        body: JSON.stringify({ auto_approve_on_signup: next }),
      });
      setAutoApprove(Boolean(res.auto_approve_on_signup));
      flashSaved();
    } catch (err) {
      setGovError((err as Error).message);
    } finally {
      setGovBusy(false);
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
  const showGovernance =
    (activeTab === "all" || activeTab === "governance") &&
    matches("governance signup auto approve approval queue directory security policy");
  const showNotifications =
    (activeTab === "all" || activeTab === "notifications") &&
    matches("notifications email security alerts product updates weekly digest");

  const hasVisibleSections = showAppearance || showGovernance || showNotifications;

  return (
    <main className="admin-main">
      <div className="flex w-full flex-col gap-4">
        <BuiPageHeader
          title="Settings"
          subtitle="Console appearance, signup approval policy, and administrator alerts."
          onOpenMobileNav={outlet?.onOpenMobileNav}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {saved ? (
                <Chip variant="bold" color="lime" role="status">
                  <RiCheckLine className="inline size-3.5 mr-0.5" aria-hidden />
                  Saved
                </Chip>
              ) : null}
              <BuiButton type="button" variant="secondary" leadingIcon={RiRefreshLine} onClick={handleResetPreferences}>
                Reset preferences
              </BuiButton>
            </div>
          }
        />

        {/* Category Filter + Quick Search */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="admin-tabs-bar" role="tablist" aria-label="Admin settings sections">
            {(
              [
                { key: "all", label: "All", count: 3 },
                { key: "appearance", label: "Appearance" },
                { key: "governance", label: "Governance" },
                { key: "notifications", label: "Notifications", count: enabledAlertsCount },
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
                <span className="text-body-semibold text-text-primary">Console preview</span>
                <Chip variant="caption" color={resolvedTheme === "dark" ? "purple" : "blue"}>
                  {resolvedTheme === "dark" ? "Dark" : "Light"}
                </Chip>
              </div>

              {/* Live Admin Console Schematic */}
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
                      <span className={cx("h-2 rounded bg-background-tertiary-default", navCollapsed ? "w-4 mx-auto" : "w-full")} />
                      <span className={cx("h-2.5 rounded bg-accent-500/85", navCollapsed ? "w-4 mx-auto" : "w-4/5")} />
                      <span className={cx("h-2 rounded bg-background-tertiary-default", navCollapsed ? "w-4 mx-auto" : "w-3/4")} />
                    </div>
                  </div>
                  <span className={cx("h-3 rounded-full bg-background-tertiary-default", navCollapsed ? "w-3" : "w-full")} />
                </div>

                <div className="flex min-w-0 flex-1 flex-col gap-2 py-0.5">
                  <div className="flex items-center justify-between">
                    <span className="h-2.5 w-14 rounded-sm bg-text-primary/80" />
                    <span
                      className={cx(
                        "h-2 w-10 rounded-full",
                        autoApprove ? "bg-yellow-500/70" : "bg-lime-500/70",
                      )}
                    />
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
                  <span className="text-caption-1-regular text-text-tertiary">Signup</span>
                  <span className="truncate text-body-2-medium text-text-primary">
                    {govLoading ? "…" : autoApprove ? "Auto" : "Manual"}
                  </span>
                </div>
              </div>
            </section>

            {/* Admin Identity & Shortcuts */}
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
                      <Chip variant="caption" color="blue">
                        {formatStatus(user.role)}
                      </Chip>
                    </div>
                    <p className="m-0 truncate text-body-2-regular text-text-secondary">{user.email}</p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 border-t border-separator-border/70 pt-2.5">
                  <BuiButtonLink
                    to="/admin/profile"
                    variant="secondary"
                    size="small"
                    leadingIcon={RiUser3Line}
                  >
                    Account
                  </BuiButtonLink>
                  <BuiButtonLink
                    to="/admin/security"
                    variant="secondary"
                    size="small"
                    trailingIcon={RiArrowRightUpLine}
                  >
                    Security & IPS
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

            {/* 1. Appearance & Layout */}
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
                        Theme polarity and sidebar width for the admin console.
                      </p>
                    </div>
                  </div>
                </div>

                <div className="divide-y divide-separator-border">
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
                          desc: "Icon-only rail for wider audit tables",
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

            {/* 2. Platform Signup Governance */}
            {showGovernance ? (
              <section className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-separator-border bg-background-secondary-default px-4 py-3">
                  <div className="flex items-center gap-2.5">
                    <span className="flex size-7 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-stat-card-icon-background">
                      <RiShieldCheckLine className="size-4 text-accent-500" aria-hidden />
                    </span>
                    <div>
                      <h2 className="m-0 text-body-semibold text-text-primary">Access governance</h2>
                      <p className="m-0 text-body-2-regular text-text-secondary">
                        Server-enforced onboarding policy persisted and audit-logged.
                      </p>
                    </div>
                  </div>
                  {govLoading ? (
                    <Chip variant="caption" color="neutral">
                      Loading…
                    </Chip>
                  ) : autoApprove ? (
                    <StatusDot tone="yellow" label="Auto-approve on" />
                  ) : (
                    <StatusDot tone="green" label="Approval required" />
                  )}
                </div>

                <div className="flex flex-col gap-3 p-4">
                  {govError ? (
                    <div className="notice error !m-0" role="alert">
                      {govError}
                    </div>
                  ) : null}

                  <div className="flex items-start justify-between gap-4 rounded-xl border border-separator-border bg-background-secondary-default/55 p-3.5">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span id="admin-auto-approve-label" className="text-body-medium text-text-primary">
                          Auto-approve verified signups
                        </span>
                        <Chip variant="caption" color={autoApprove ? "yellow" : "lime"}>
                          {autoApprove ? "Immediate access" : "Queue gated"}
                        </Chip>
                      </div>
                      <p className="m-0 mt-1 text-body-2-regular text-text-secondary">
                        {autoApprove
                          ? "Users who confirm their email address become active immediately without waiting for administrator review."
                          : "Users who confirm their email remain in pending_approval until an administrator approves them in Directory."}
                      </p>
                    </div>

                    <BuiSwitch
                      checked={autoApprove}
                      disabled={govLoading || govBusy}
                      onChange={(next) => void handleToggleAutoApprove(next)}
                      ariaLabelledBy="admin-auto-approve-label"
                    />
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 px-1">
                    <span className="text-caption-1-regular text-text-tertiary">
                      Changes emit an <code className="font-mono">admin_settings_updated</code> audit event.
                    </span>
                    <BuiButtonLink
                      to="/admin/directory?status=pending_approval"
                      variant="secondary"
                      size="small"
                      trailingIcon={RiArrowRightUpLine}
                    >
                      Approval queue
                    </BuiButtonLink>
                  </div>
                </div>
              </section>
            ) : null}

            {/* 3. Admin Email Notifications */}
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
                        Manage administrator alert and digest preferences.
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
                      desc: "Sign-in notices and administrator security alerts.",
                      Icon: RiShieldKeyholeLine,
                    },
                    {
                      key: "emailProductUpdates" as const,
                      title: "Product updates",
                      desc: "Platform capability and identity lifecycle changes.",
                      Icon: RiSparklingLine,
                    },
                    {
                      key: "emailWeeklyDigest" as const,
                      title: "Weekly digest",
                      desc: "Identity and workspace weekly summary totals.",
                      Icon: RiCalendarCheckLine,
                    },
                  ].map((item) => {
                    const checked = prefs[item.key];
                    const Icon = item.Icon;
                    const labelId = `admin-pref-${item.key}`;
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
          </div>
        </div>
      </div>
    </main>
  );
}
