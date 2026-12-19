import { useCallback, useEffect, useMemo, useState } from "react";
import {
  RiCalendarCheckLine,
  RiCheckLine,
  RiCommandLine,
  RiCursorLine,
  RiEqualizerLine,
  RiLockLine,
  RiNotification3Line,
  RiPaletteLine,
  RiPulseLine,
  RiRefreshLine,
  RiShieldKeyholeLine,
  RiShieldUserLine,
  RiSideBarLine,
  RiSparklingLine,
  RiSpeedUpLine,
  RiTimeLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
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
import { cx } from "@/utils/cx";

type AdminSettingsTab = "all" | "appearance" | "console" | "governance" | "notifications";

/** Admin Console settings: Appearance, signup governance gate, and admin alerts. */
export function AdminSettingsPage() {
  useDocumentTitle("Admin Settings · VERITAS");
  const { push } = useToast();
  const themePreference = useThemePreference();

  const [prefs, setPrefs] = useState<UserPreferences>(() => readPreferences());
  const [navMode, setNavMode] = useState<NavSidebarMode>(() => readNavMode("admin"));
  const [navCollapsed, setNavCollapsed] = useState(() => readNavCollapsed("admin"));
  const [saved, setSaved] = useState(false);

  const [activeTab, setActiveTab] = useState<AdminSettingsTab>("all");
  const [query, setQuery] = useState("");

  const [autoApprove, setAutoApprove] = useState(false);
  const [govLoading, setGovLoading] = useState(true);
  const [govBusy, setGovBusy] = useState(false);
  const [govError, setGovError] = useState<string | null>(null);

  const flashSaved = useCallback(() => {
    setSaved(true);
    window.setTimeout(() => setSaved(false), 1800);
  }, []);

  useEffect(() => {
    const unsubCollapse = subscribeNavCollapsed("admin", setNavCollapsed);
    const unsubMode = subscribeNavMode("admin", setNavMode);
    return () => {
      unsubCollapse();
      unsubMode();
    };
  }, []);

  useEffect(() => {
    let active = true;
    api<{ auto_approve_on_signup: boolean }>("/admin/settings")
      .then((res) => {
        if (active) setAutoApprove(Boolean(res.auto_approve_on_signup));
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

  function patchPrefs(patch: Partial<UserPreferences>) {
    const next = { ...prefs, ...patch };
    writePreferences(next);
    setPrefs(next);
    flashSaved();
  }

  function handleSidebarMode(mode: NavSidebarMode) {
    setNavMode(mode);
    writeNavMode("admin", mode);
    flashSaved();
  }

  function handleManualCollapsed(collapsed: boolean) {
    setNavMode("manual");
    setNavCollapsed(collapsed);
    writeNavMode("admin", "manual");
    writeNavCollapsed("admin", collapsed);
    flashSaved();
  }

  function handleResetPreferences() {
    resetPreferences();
    writeNavMode("admin", "hover");
    setPrefs(readPreferences());
    setNavMode("hover");
    setNavCollapsed(true);
    push("Admin console preferences reset", "info");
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
      push(
        res.auto_approve_on_signup ? "Auto-approve signups enabled" : "Manual admin approval required",
        "success",
      );
      flashSaved();
    } catch (err) {
      setGovError((err as Error).message || "Could not update governance policy.");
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
    matches("appearance theme dark light system sidebar nav hover fixed manual compact expanded");
  const showConsoleControls =
    (activeTab === "all" || activeTab === "console") &&
    matches("console density compact comfortable motion reduced timestamps utc local shortcuts ips telemetry");
  const showGovernance =
    (activeTab === "all" || activeTab === "governance") &&
    matches("governance signup auto approve approval queue directory security policy");
  const showNotifications =
    (activeTab === "all" || activeTab === "notifications") &&
    matches("notifications email security alerts product updates weekly digest");

  const hasVisibleSections = showAppearance || showConsoleControls || showGovernance || showNotifications;

  return (
    <main className="mx-auto flex w-full max-w-[1160px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title="Admin Settings"
        subtitle="Console appearance, signup approval policy, and administrator alert defaults."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {saved ? <SuccessBadge>Saved</SuccessBadge> : null}
            <Button
              type="button"
              variant="secondary"
              leadingIcon={RiRefreshLine}
              onClick={handleResetPreferences}
            >
              Reset preferences
            </Button>
          </div>
        }
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          size="sm"
          ariaLabel="Admin settings sections"
          value={activeTab}
          onChange={setActiveTab}
          items={[
            { id: "all", label: "All", count: 4 },
            { id: "appearance", label: "Appearance" },
            { id: "console", label: "Console" },
            { id: "governance", label: "Governance" },
            { id: "notifications", label: "Notifications", count: enabledAlertsCount },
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
                  Theme polarity and sidebar width for the admin console.
                </p>
              </div>
            </div>
            <Badge tone="neutral">{themeLabel(themePreference)}</Badge>
          </div>

          <div className="flex flex-col gap-5">
            <ThemeToggle appearance="cards" />

            <div className="border-t border-[var(--border-subtle)] pt-4">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="m-0 text-[13px] font-semibold text-[var(--text-primary)]">
                    Admin navigation bar behavior
                  </p>
                  <p className="m-0 text-[12px] text-[var(--text-muted)]">
                    Expand automatically on hover, lock fixed open, or control manually via ⌘B.
                  </p>
                </div>
                <Badge tone="neutral">
                  {navMode === "hover" ? "Hover expand" : navMode === "fixed" ? "Fixed 232px" : navCollapsed ? "Manual rail" : "Manual open"}
                </Badge>
              </div>

              <div role="radiogroup" aria-label="Admin sidebar behavior" className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {[
                  {
                    mode: "hover" as const,
                    title: "Expand on hover",
                    desc: "58px icon rail floats open smoothly on hover",
                    Icon: RiCursorLine,
                  },
                  {
                    mode: "fixed" as const,
                    title: "Fixed open",
                    desc: "Locked expanded with full console route labels",
                    Icon: RiLockLine,
                  },
                  {
                    mode: "manual" as const,
                    title: "Manual open / close",
                    desc: "Toggle open or collapsed via rail button or ⌘B",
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
                      Choose default docked state between 58px icon rail and 232px full console rail.
                    </p>
                  </div>
                  <SegmentedSwitch
                    ariaLabel="Admin manual sidebar state"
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

      {showConsoleControls ? (
        <Panel>
          <div className="mb-4 flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
            <div className="flex items-center gap-2.5">
              <span className="flex size-8 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                <RiEqualizerLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  Console Controls &amp; Telemetry
                </h2>
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  Table density, motion choreography, audit timestamp zone, and safety prompts.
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
                  <span className="block text-[13px] font-semibold text-[var(--text-primary)]">Console density</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Tightens directory, file manager, and audit tables.</span>
                </div>
              </div>
              <SegmentedSwitch
                ariaLabel="Admin console density"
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
                  <span className="block text-[13px] font-semibold text-[var(--text-primary)]">Reduced motion</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Disable animated sweeps and sidebar/button spring physics.</span>
                </div>
              </div>
              <SegmentedSwitch
                ariaLabel="Admin motion mode"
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
                  <span className="block text-[13px] font-semibold text-[var(--text-primary)]">Audit timestamp zone</span>
                  <span className="text-[12px] text-[var(--text-muted)]">Render platform events in local browser time or ISO UTC.</span>
                </div>
              </div>
              <SegmentedSwitch
                ariaLabel="Admin timestamp format"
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
                  title: "Show shortcut badges (⌃L / ⌘B)",
                  desc: "Display keycaps inside admin quick-search and rail controls.",
                  Icon: RiCommandLine,
                },
                {
                  key: "confirmDestructiveActions",
                  title: "Two-step IPS & account safety lock",
                  desc: "Require armed confirmation click before account suspension or IP quarantine.",
                  Icon: RiShieldKeyholeLine,
                },
                {
                  key: "liveStreamUpdates",
                  title: "Real-time audit stream subscription",
                  desc: "Auto-append live security and authentication events.",
                  Icon: RiPulseLine,
                },
              ] as const
            ).map((item) => {
              const Icon = item.Icon;
              const checked = prefs[item.key];
              return (
                <div key={item.key} className="flex items-center justify-between gap-4 py-3 last:pb-1">
                  <div className="flex min-w-0 items-start gap-3">
                    <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                      <Icon className="size-4" aria-hidden="true" />
                    </span>
                    <div className="min-w-0">
                      <span className="block text-[13px] font-semibold text-[var(--text-primary)]">{item.title}</span>
                      <span className="text-[12px] text-[var(--text-muted)]">{item.desc}</span>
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

      {showGovernance ? (
        <Panel>
          <div className="mb-3 flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
            <div className="flex items-center gap-2.5">
              <span className="flex size-8 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                <RiShieldUserLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  Signup Governance Policy
                </h2>
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  Controls whether verified email accounts enter pending approval or activate immediately.
                </p>
              </div>
            </div>
            <StatusDot
              tone={govLoading ? "neutral" : autoApprove ? "yellow" : "green"}
              label={govLoading ? "Loading…" : autoApprove ? "Auto-activate" : "Manual review"}
            />
          </div>

          {govError ? <AlertBanner tone="error" className="mb-3">{govError}</AlertBanner> : null}

          <div className="flex items-center justify-between gap-4 py-2">
            <div>
              <span className="block text-[13.5px] font-semibold text-[var(--text-primary)]">
                Auto-approve verified signups
              </span>
              <span className="text-[12.5px] text-[var(--text-muted)]">
                When disabled, newly verified users wait in the User Directory approval queue until an administrator approves them.
              </span>
            </div>
            <Switch
              checked={autoApprove}
              disabled={govLoading || govBusy}
              onChange={(next) => void handleToggleAutoApprove(next)}
              ariaLabel="Toggle auto approve on signup"
            />
          </div>
        </Panel>
      ) : null}

      {showNotifications ? (
        <Panel>
          <div className="mb-3 flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
            <div className="flex items-center gap-2.5">
              <span className="flex size-8 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
                <RiNotification3Line className="size-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                  Administrator Email Digests
                </h2>
                <p className="m-0 text-[12px] text-[var(--text-muted)]">
                  Local alert delivery defaults stored in your browser.
                </p>
              </div>
            </div>
          </div>

          <div className="divide-y divide-[var(--border-subtle)]">
            {(
              [
                {
                  key: "emailSecurityAlerts",
                  title: "Security alerts",
                  desc: "Account sign-ins, force resets, and IPS quarantine events.",
                  Icon: RiShieldKeyholeLine,
                },
                {
                  key: "emailProductUpdates",
                  title: "Product updates",
                  desc: "Platform scanner releases and changelog advisories.",
                  Icon: RiSparklingLine,
                },
                {
                  key: "emailWeeklyDigest",
                  title: "Weekly digest",
                  desc: "Weekly summary of active accounts and scan volumes.",
                  Icon: RiCalendarCheckLine,
                },
              ] as const
            ).map((item) => {
              const Icon = item.Icon;
              const checked = prefs[item.key];
              return (
                <div key={item.key} className="flex items-center justify-between gap-4 py-3 first:pt-1 last:pb-1">
                  <div className="flex min-w-0 items-start gap-3">
                    <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                      <Icon className="size-4" aria-hidden="true" />
                    </span>
                    <div className="min-w-0">
                      <span className="block text-[13px] font-semibold text-[var(--text-primary)]">
                        {item.title}
                      </span>
                      <span className="text-[12px] text-[var(--text-muted)]">{item.desc}</span>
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
    </main>
  );
}
