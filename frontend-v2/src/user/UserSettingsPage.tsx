import { useCallback, useEffect, useMemo, useState } from "react";
import {
  RiArrowRightUpLine,
  RiCalendarCheckLine,
  RiCheckLine,
  RiCommandLine,
  RiCursorLine,
  RiEqualizerLine,
  RiGithubFill,
  RiLockLine,
  RiNotification3Line,
  RiPaletteLine,
  RiPulseLine,
  RiRefreshLine,
  RiShieldKeyholeLine,
  RiSideBarLine,
  RiSparklingLine,
  RiSpeedUpLine,
  RiTimeLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  ButtonLink,
  ConfirmButton,
  EmptyState,
  PageHeader,
  Panel,
  SearchField,
  SegmentedSwitch,
  StatusDot,
  SuccessBadge,
  Switch,
  Tabs,
  ThemeToggle,
  useToast,
} from "@/design-system";
import { api } from "@/lib/api";
import { useDocumentTitle } from "@/lib/documentTitle";
import {
  readNavCollapsed,
  readNavMode,
  subscribeNavCollapsed,
  subscribeNavMode,
  writeNavCollapsed,
  writeNavMode,
  type NavSidebarMode,
} from "@/lib/navPreference";
import {
  readPreferences,
  resetPreferences,
  writePreferences,
  type MotionMode,
  type TimestampFormat,
  type UiDensity,
  type UserPreferences,
} from "@/lib/preferences";
import { themeLabel, useThemePreference } from "@/lib/theme";
import { formatLocalDateTime } from "@/lib/time";
import { cx } from "@/utils/cx";

type UserNotificationPrefs = {
  notify_on_scan_started: boolean;
  notify_on_scan_completed: boolean;
  notify_on_scan_failed: boolean;
  notify_on_critical_findings: boolean;
  receive_admin_updates: boolean;
  receive_admin_promotions: boolean;
  receive_admin_alerts: boolean;
};

type SettingsTab = "all" | "appearance" | "workspace" | "notifications" | "integrations";

type GitHubStatus = {
  configured: boolean;
  connected: boolean;
  needs_reauth?: boolean;
  github_login?: string | null;
  avatar_url?: string | null;
  scopes?: string | null;
  connected_at?: string | null;
};

const DEFAULT_SCAN_PREFS: UserNotificationPrefs = {
  notify_on_scan_started: true,
  notify_on_scan_completed: true,
  notify_on_scan_failed: true,
  notify_on_critical_findings: true,
  receive_admin_updates: true,
  receive_admin_promotions: true,
  receive_admin_alerts: true,
};

/** Workspace preferences, notification feeds, and GitHub connection management. */
export function UserSettingsPage() {
  useDocumentTitle("Settings · VERITAS");
  const { push } = useToast();
  const themePreference = useThemePreference();

  const [prefs, setPrefs] = useState<UserPreferences>(() => readPreferences());
  const [navMode, setNavMode] = useState<NavSidebarMode>(() => readNavMode("user"));
  const [navCollapsed, setNavCollapsed] = useState(() => readNavCollapsed("user"));
  const [activeTab, setActiveTab] = useState<SettingsTab>("all");
  const [query, setQuery] = useState("");
  const [saved, setSaved] = useState(false);

  const [scanNotifPrefs, setScanNotifPrefs] = useState<UserNotificationPrefs>(DEFAULT_SCAN_PREFS);
  const [gh, setGh] = useState<GitHubStatus | null>(null);
  const [ghLoading, setGhLoading] = useState(true);
  const [ghBusy, setGhBusy] = useState(false);
  const [ghError, setGhError] = useState<string | null>(null);

  const flashSaved = useCallback(() => {
    setSaved(true);
    window.setTimeout(() => setSaved(false), 1800);
  }, []);

  useEffect(() => {
    const unsubCollapse = subscribeNavCollapsed("user", setNavCollapsed);
    const unsubMode = subscribeNavMode("user", setNavMode);
    return () => {
      unsubCollapse();
      unsubMode();
    };
  }, []);

  const loadRemote = useCallback(async () => {
    setGhLoading(true);
    setGhError(null);
    try {
      const [ghRes, notifRes] = await Promise.all([
        api<GitHubStatus>("/workspace/github/status"),
        api<{ preferences: UserNotificationPrefs }>("/workspace/notification-preferences").catch(
          () => ({ preferences: DEFAULT_SCAN_PREFS }),
        ),
      ]);
      setGh(ghRes);
      setScanNotifPrefs(notifRes.preferences || DEFAULT_SCAN_PREFS);
    } catch (err) {
      setGhError((err as Error).message || "Could not load remote workspace settings.");
    } finally {
      setGhLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadRemote();
  }, [loadRemote]);

  function patchPrefs(patch: Partial<UserPreferences>) {
    const next = { ...prefs, ...patch };
    writePreferences(next);
    setPrefs(next);
    flashSaved();
  }

  async function patchScanNotifPrefs(patch: Partial<UserNotificationPrefs>) {
    const prev = scanNotifPrefs;
    setScanNotifPrefs((curr: UserNotificationPrefs) => ({ ...curr, ...patch }));
    try {
      const res = await api<{ preferences: UserNotificationPrefs }>("/workspace/notification-preferences", {
        method: "PUT",
        body: JSON.stringify(patch),
      });
      setScanNotifPrefs(res.preferences || { ...prev, ...patch });
      flashSaved();
    } catch (err) {
      setScanNotifPrefs(prev);
      setGhError((err as Error).message || "Could not update notification preferences.");
    }
  }

  function handleSidebarMode(mode: NavSidebarMode) {
    writeNavMode("user", mode);
    setNavMode(mode);
    flashSaved();
  }

  function handleManualCollapsed(collapsed: boolean) {
    writeNavMode("user", "manual");
    writeNavCollapsed("user", collapsed);
    setNavMode("manual");
    setNavCollapsed(collapsed);
    flashSaved();
  }

  function handleResetDefaults() {
    resetPreferences();
    writeNavMode("user", "hover");
    setPrefs(readPreferences());
    setNavMode("hover");
    setNavCollapsed(true);
    push("Workspace preferences reset to defaults", "info");
    flashSaved();
  }

  async function handleDisconnectGithub() {
    setGhBusy(true);
    setGhError(null);
    try {
      await api("/workspace/github/disconnect", { method: "POST" });
      push("GitHub OAuth token disconnected", "info");
      await loadRemote();
    } catch (err) {
      setGhError((err as Error).message || "Could not disconnect GitHub.");
    } finally {
      setGhBusy(false);
    }
  }

  const enabledAlertsCount = useMemo(() => {
    let count = 0;
    if (prefs.emailSecurityAlerts) count += 1;
    if (prefs.emailProductUpdates) count += 1;
    if (prefs.emailWeeklyDigest) count += 1;
    return count;
  }, [prefs]);

  const q = query.trim().toLowerCase();
  const matches = (keywords: string) => !q || keywords.toLowerCase().includes(q);

  const showAppearance =
    (activeTab === "all" || activeTab === "appearance") &&
    matches("appearance theme dark light system sidebar nav hover fixed manual compact expanded");
  const showWorkspaceControls =
    (activeTab === "all" || activeTab === "workspace") &&
    matches("interface density compact comfortable motion reduced timestamps utc local shortcuts confirm websocket diff");
  const showNotifications =
    (activeTab === "all" || activeTab === "notifications") &&
    matches("notifications email security alerts product updates weekly digest scan");
  const showIntegrations =
    (activeTab === "all" || activeTab === "integrations") &&
    matches("github oauth repositories connect integration token reauth");

  const hasVisibleSections = showAppearance || showWorkspaceControls || showNotifications || showIntegrations;

  return (
    <main className="mx-auto flex w-full max-w-[1160px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title="Settings"
        subtitle="Workspace appearance, navigation density, alert feeds, and GitHub OAuth access."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {saved ? <SuccessBadge>Saved</SuccessBadge> : null}
            <Button
              type="button"
              variant="secondary"
              leadingIcon={RiRefreshLine}
              onClick={handleResetDefaults}
            >
              Reset defaults
            </Button>
          </div>
        }
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          size="sm"
          ariaLabel="Settings categories"
          value={activeTab}
          onChange={setActiveTab}
          items={[
            { id: "all", label: "All", count: 4 },
            { id: "appearance", label: "Appearance" },
            { id: "workspace", label: "Interface" },
            { id: "notifications", label: "Notifications", count: enabledAlertsCount },
            { id: "integrations", label: "GitHub" },
          ]}
        />
        <SearchField
          value={query}
          onChange={setQuery}
          placeholder="Filter settings…"
          className="w-full sm:w-64"
        />
      </div>

      {!hasVisibleSections ? (
        <EmptyState
          title="No matching settings"
          description={`No controls matched "${query}".`}
          action={
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setQuery("");
                setActiveTab("all");
              }}
            >
              Clear filter
            </Button>
          }
        />
      ) : null}

      {showAppearance ? (
        <Panel>
          <div className="mb-4 flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
            <div className="flex items-center gap-2.5">
              <span className="flex size-8 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                <RiPaletteLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  Appearance &amp; layout
                </h2>
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  Calibrated Pure Light &amp; Deep Black polarity plus sidebar rail width.
                </p>
              </div>
            </div>
            <Badge tone="neutral">{themeLabel(themePreference)}</Badge>
          </div>

          <div className="flex flex-col gap-5">
            <div>
              <p className="m-0 mb-2 text-[13px] font-semibold text-[var(--text-primary)]">
                Color theme
              </p>
              <ThemeToggle appearance="cards" />
            </div>

            <div className="border-t border-[var(--border-subtle)] pt-4">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="m-0 text-[13px] font-semibold text-[var(--text-primary)]">
                    Left navigation bar behavior
                  </p>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    Expand automatically on hover, lock fixed open, or control manually via button or ⌘B.
                  </p>
                </div>
                <Badge tone="neutral">
                  {navMode === "hover" ? "Hover expand" : navMode === "fixed" ? "Fixed 244px" : navCollapsed ? "Manual rail" : "Manual open"}
                </Badge>
              </div>

              <div role="radiogroup" aria-label="Left navigation behavior" className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {[
                  {
                    mode: "hover" as const,
                    title: "Expand on hover",
                    desc: "64px icon rail floats open on pointer hover without shifting content",
                    Icon: RiCursorLine,
                  },
                  {
                    mode: "fixed" as const,
                    title: "Fixed open",
                    desc: "Always docked expanded with labels and search bar visible",
                    Icon: RiLockLine,
                  },
                  {
                    mode: "manual" as const,
                    title: "Manual open / close",
                    desc: "Open or collapse explicitly using rail button or ⌘B shortcut",
                    Icon: RiSideBarLine,
                  },
                ].map((opt) => {
                  const selected = navMode === opt.mode;
                  const Icon = opt.Icon;
                  return (
                    <button
                      key={opt.mode}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() => handleSidebarMode(opt.mode)}
                      className={cx(
                        "flex cursor-pointer items-center justify-between gap-3 rounded-[8px] border px-3.5 py-3 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                        selected
                          ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)]"
                          : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--border-control)]",
                      )}
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span
                          className={cx(
                            "flex size-8 shrink-0 items-center justify-center rounded-[6px] border",
                            selected
                              ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]",
                          )}
                        >
                          <Icon className="size-4" aria-hidden="true" />
                        </span>
                        <div className="min-w-0">
                          <p className="m-0 text-[13px] font-semibold text-[var(--text-primary)]">
                            {opt.title}
                          </p>
                          <p className="m-0 truncate text-[12px] text-[var(--text-muted)]">
                            {opt.desc}
                          </p>
                        </div>
                      </div>
                      {selected ? (
                        <RiCheckLine className="size-4 shrink-0 text-[var(--text-accent)]" aria-hidden="true" />
                      ) : null}
                    </button>
                  );
                })}
              </div>

              {navMode === "manual" ? (
                <div className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-[7px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/70 px-3.5 py-2.5">
                  <div>
                    <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">Manual rail state</span>
                    <p className="m-0 text-[11.5px] text-[var(--text-muted)]">
                      Switch between compact icon rail (64px) and full width (244px).
                    </p>
                  </div>
                  <SegmentedSwitch
                    ariaLabel="Manual sidebar state"
                    value={navCollapsed ? "collapsed" : "open"}
                    onChange={(next) => handleManualCollapsed(next === "collapsed")}
                    items={[
                      { id: "open", label: "Open" },
                      { id: "collapsed", label: "Collapsed" },
                    ]}
                  />
                </div>
              ) : null}
            </div>
          </div>
        </Panel>
      ) : null}

      {showWorkspaceControls ? (
        <Panel>
          <div className="mb-4 flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
            <div className="flex items-center gap-2.5">
              <span className="flex size-8 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                <RiEqualizerLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  Interface &amp; workflow controls
                </h2>
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  Live density, motion choreography, timestamp precision, and scan automation defaults.
                </p>
              </div>
            </div>
            <Badge tone="neutral">{prefs.density === "compact" ? "Compact" : "Comfortable"}</Badge>
          </div>

          <div className="divide-y divide-[var(--border-subtle)]">
            <div className="flex flex-wrap items-center justify-between gap-4 py-3 first:pt-1">
              <div className="flex items-center gap-3">
                <span className="flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  <RiEqualizerLine className="size-4" aria-hidden="true" />
                </span>
                <div>
                  <span className="block text-[13px] font-semibold text-[var(--text-primary)]">Interface density</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Tightens table rows and card grids across all views.</span>
                </div>
              </div>
              <SegmentedSwitch
                ariaLabel="Interface density"
                value={prefs.density}
                onChange={(next) => patchPrefs({ density: next as UiDensity })}
                items={[
                  { id: "comfortable", label: "Comfortable" },
                  { id: "compact", label: "Compact" },
                ]}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 py-3">
              <div className="flex items-center gap-3">
                <span className="flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  <RiSpeedUpLine className="size-4" aria-hidden="true" />
                </span>
                <div>
                  <span className="block text-[13px] font-semibold text-[var(--text-primary)]">Motion &amp; micro-animations</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Reduce hover springs, progress beams, and fade transitions.</span>
                </div>
              </div>
              <SegmentedSwitch
                ariaLabel="Motion preference"
                value={prefs.motion}
                onChange={(next) => patchPrefs({ motion: next as MotionMode })}
                items={[
                  { id: "full", label: "Standard" },
                  { id: "reduced", label: "Reduced" },
                ]}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 py-3">
              <div className="flex items-center gap-3">
                <span className="flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  <RiTimeLine className="size-4" aria-hidden="true" />
                </span>
                <div>
                  <span className="block text-[13px] font-semibold text-[var(--text-primary)]">Timestamp timezone</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Switch scan and audit timestamps between local browser time and ISO UTC.</span>
                </div>
              </div>
              <SegmentedSwitch
                ariaLabel="Timestamp format"
                value={prefs.timestampFormat}
                onChange={(next) => patchPrefs({ timestampFormat: next as TimestampFormat })}
                items={[
                  { id: "local", label: "Local" },
                  { id: "utc", label: "ISO UTC" },
                ]}
              />
            </div>

            {(
              [
                {
                  key: "showKeyboardHints",
                  title: "Show shortcut keycaps (⌘K / ⌘B)",
                  desc: "Display keyboard shortcut badges inside sidebars and command triggers.",
                  Icon: RiCommandLine,
                },
                {
                  key: "confirmDestructiveActions",
                  title: "Two-step confirmation arming",
                  desc: "Require secondary confirmation click before deleting projects or disconnecting tokens.",
                  Icon: RiShieldKeyholeLine,
                },
                {
                  key: "liveStreamUpdates",
                  title: "Live WebSocket telemetry updates",
                  desc: "Stream real-time scanner progress and AI triage output automatically.",
                  Icon: RiPulseLine,
                },
                {
                  key: "autoExpandDiffOnCritical",
                  title: "Auto-expand remediation diff on Critical",
                  desc: "Open code patch preview automatically when inspecting Critical findings.",
                  Icon: RiSparklingLine,
                },
              ] as const
            ).map((item) => {
              const checked = prefs[item.key];
              const Icon = item.Icon;
              return (
                <div key={item.key} className="flex items-center justify-between gap-4 py-3 last:pb-1">
                  <div className="flex min-w-0 items-start gap-3">
                    <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                      <Icon className="size-4" aria-hidden="true" />
                    </span>
                    <div className="min-w-0">
                      <span className="block text-[13px] font-semibold text-[var(--text-primary)]">{item.title}</span>
                      <p className="m-0 mt-0.5 text-[12px] text-[var(--text-muted)]">{item.desc}</p>
                    </div>
                  </div>
                  <Switch
                    checked={checked}
                    onChange={(next) => patchPrefs({ [item.key]: next })}
                    ariaLabel={item.title}
                  />
                </div>
              );
            })}
          </div>
        </Panel>
      ) : null}

      {showNotifications ? (
        <div className="flex flex-col gap-4">
          <Panel>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
              <div className="flex items-center gap-2.5">
                <span className="flex size-8 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                  <RiNotification3Line className="size-4" aria-hidden="true" />
                </span>
                <div>
                  <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                    Email notifications
                  </h2>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    Choose which account and workspace messages are delivered.
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-1.5">
                <Button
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
                </Button>
                <Button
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
                </Button>
              </div>
            </div>

            <div className="divide-y divide-[var(--border-subtle)]">
              {(
                [
                  {
                    key: "emailSecurityAlerts",
                    title: "Security alerts",
                    desc: "Sign-in events, password resets, and account status notices.",
                    Icon: RiShieldKeyholeLine,
                  },
                  {
                    key: "emailProductUpdates",
                    title: "Product updates",
                    desc: "New scan capabilities and workspace improvements.",
                    Icon: RiSparklingLine,
                  },
                  {
                    key: "emailWeeklyDigest",
                    title: "Weekly digest",
                    desc: "Weekly summary of repository scans and finding totals.",
                    Icon: RiCalendarCheckLine,
                  },
                ] as const
              ).map((item) => {
                const checked = prefs[item.key];
                const Icon = item.Icon;
                return (
                  <div key={item.key} className="flex items-center justify-between gap-4 py-3 first:pt-1 last:pb-1">
                    <div className="flex min-w-0 items-start gap-3">
                      <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                        <Icon className="size-4" aria-hidden="true" />
                      </span>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                            {item.title}
                          </span>
                          <Badge size="sm" tone={checked ? "success" : "neutral"}>
                            {checked ? "On" : "Off"}
                          </Badge>
                        </div>
                        <p className="m-0 mt-0.5 text-[12px] text-[var(--text-muted)]">{item.desc}</p>
                      </div>
                    </div>
                    <Switch
                      checked={checked}
                      onChange={(next) => patchPrefs({ [item.key]: next })}
                      ariaLabel={item.title}
                    />
                  </div>
                );
              })}
            </div>
          </Panel>

          <Panel>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
              <div>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  Notify on scan &amp; inbox feeds
                </h2>
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  Control real-time in-app notifications synced to your Notification Center.
                </p>
              </div>
              <ButtonLink
                to="/user/notifications"
                variant="secondary"
                size="xs"
                trailingIcon={RiArrowRightUpLine}
              >
                Open Notifications
              </ButtonLink>
            </div>

            <div className="divide-y divide-[var(--border-subtle)]">
              {(
                [
                  {
                    key: "notify_on_scan_started",
                    title: "Notify when scan starts",
                    desc: "Immediate alert when a scan is queued on any project or branch.",
                  },
                  {
                    key: "notify_on_scan_completed",
                    title: "Notify when scan completes",
                    desc: "Summary notification with findings count and quick link to report.",
                  },
                  {
                    key: "notify_on_critical_findings",
                    title: "Critical & CISA KEV exploit alerts",
                    desc: "High-priority alert whenever critical or actively exploited flaws are found.",
                  },
                  {
                    key: "receive_admin_updates",
                    title: "Platform updates & announcements",
                    desc: "Updates and product notes broadcast by administrators.",
                  },
                  {
                    key: "receive_admin_promotions",
                    title: "Promotions & feature highlights",
                    desc: "Optional promotional announcements and event notifications.",
                  },
                ] as const
              ).map((item) => (
                <div key={item.key} className="flex items-center justify-between gap-4 py-3 first:pt-1 last:pb-1">
                  <div className="min-w-0">
                    <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                      {item.title}
                    </span>
                    <p className="m-0 mt-0.5 text-[12px] text-[var(--text-muted)]">{item.desc}</p>
                  </div>
                  <Switch
                    checked={scanNotifPrefs[item.key]}
                    onChange={(next) => void patchScanNotifPrefs({ [item.key]: next })}
                    ariaLabel={item.title}
                  />
                </div>
              ))}
            </div>
          </Panel>
        </div>
      ) : null}

      {showIntegrations ? (
        <Panel>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
            <div className="flex items-center gap-2.5">
              <span className="flex size-8 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-primary)]">
                <RiGithubFill className="size-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  GitHub integration
                </h2>
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  OAuth token used to list and clone repositories you own.
                </p>
              </div>
            </div>
            {ghLoading ? (
              <Badge tone="neutral">Checking…</Badge>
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

          {ghError ? <AlertBanner tone="error" className="mb-3">{ghError}</AlertBanner> : null}

          {ghLoading ? (
            <p className="m-0 text-[13px] text-[var(--text-muted)]">Loading GitHub status…</p>
          ) : !gh?.configured ? (
            <p className="m-0 text-[13px] text-[var(--text-muted)]">
              GitHub OAuth is not configured on this server. Contact an administrator to enable repository linking.
            </p>
          ) : gh.connected ? (
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/60 p-4">
              <div className="flex min-w-0 items-center gap-3">
                {gh.avatar_url ? (
                  <img
                    src={gh.avatar_url}
                    alt=""
                    width={38}
                    height={38}
                    className="size-10 shrink-0 rounded-full border border-[var(--border-control)] object-cover"
                  />
                ) : (
                  <span className="flex size-10 shrink-0 items-center justify-center rounded-full border border-[var(--border-control)] bg-[var(--bg-surface)]">
                    <RiGithubFill className="size-5 text-[var(--text-primary)]" aria-hidden="true" />
                  </span>
                )}
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[14px] font-bold text-[var(--text-primary)]">
                      @{gh.github_login || "github"}
                    </span>
                    {gh.needs_reauth ? <Badge tone="medium">Reauthorization required</Badge> : null}
                  </div>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    {gh.connected_at
                      ? `Connected ${formatLocalDateTime(gh.connected_at)}`
                      : "Active OAuth token"}
                    {gh.scopes ? ` · Scopes: ${gh.scopes}` : ""}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {gh.needs_reauth ? (
                  <a
                    href="/workspace/github/authorize"
                    className="ss-btn ss-btn--primary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
                  >
                    <RiGithubFill className="size-4" aria-hidden="true" />
                    <span>Reconnect</span>
                  </a>
                ) : (
                  <ButtonLink
                    to="/user/projects/new"
                    variant="secondary"
                    size="sm"
                    trailingIcon={RiArrowRightUpLine}
                  >
                    New project
                  </ButtonLink>
                )}
                <ConfirmButton
                  size="sm"
                  variant="danger"
                  confirmLabel="Confirm disconnect"
                  loading={ghBusy}
                  onConfirm={() => void handleDisconnectGithub()}
                >
                  Disconnect
                </ConfirmButton>
              </div>
            </div>
          ) : (
            <EmptyState
              icon={RiGithubFill}
              title="No GitHub account linked"
              description="Authorize read access to import and scan repositories you own."
              action={
                <a
                  href="/workspace/github/authorize"
                  className="ss-btn ss-btn--primary ss-btn--md inline-flex items-center gap-2 no-underline"
                >
                  <RiGithubFill className="size-4" aria-hidden="true" />
                  <span>Connect GitHub</span>
                </a>
              }
            />
          )}
        </Panel>
      ) : null}
    </main>
  );
}
