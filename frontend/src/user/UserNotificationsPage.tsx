import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import {
  RiAlarmWarningLine,
  RiArrowRightUpLine,
  RiChat3Line,
  RiCheckDoubleLine,
  RiCheckLine,
  RiCloseLine,
  RiDeleteBinLine,
  RiEqualizerLine,
  RiGiftLine,
  RiMegaphoneLine,
  RiNotification3Line,
  RiRadarLine,
  RiTeamLine,
} from "@remixicon/react";
import { cx } from "@/utils/cx";
import { LoadingMark } from "../components/LoadingMark";
import { BuiButton } from "../components/boardui/Button";
import { Chip, Counter, type ChipColor } from "../components/boardui/Chip";
import { BuiPageHeader, BuiSearchPill, BuiStatRow, type BuiStatItem } from "../components/boardui/MarketingWidgets";
import { BuiSwitch } from "../components/boardui/Switch";
import { api } from "../lib/api";
import { avatarUrl } from "../lib/avatars";
import { formatLocalDateTime } from "../lib/time";
import { useWorkspaceWs } from "../lib/useWorkspaceWs";
import type {
  AppNotificationItem,
  NotificationListResponse,
  NotificationPreferences,
} from "../lib/workspace";

type ShellContext = { onOpenMobileNav?: () => void };

type FilterTab = "all" | "unread" | "alert" | "update" | "message" | "promotion" | "scan" | "team_invite";

const DEFAULT_PREFS: NotificationPreferences = {
  notify_on_scan_started: false,
  notify_on_scan_completed: true,
  notify_on_scan_failed: true,
  notify_on_critical_findings: true,
  receive_admin_updates: true,
  receive_admin_promotions: true,
  receive_admin_alerts: true,
};

function categoryMeta(category: string): {
  label: string;
  color: ChipColor;
  Icon: typeof RiNotification3Line;
} {
  switch (category) {
    case "alert":
      return { label: "Alert", color: "rose", Icon: RiAlarmWarningLine };
    case "promotion":
      return { label: "Promotion", color: "purple", Icon: RiGiftLine };
    case "message":
      return { label: "Message", color: "blue", Icon: RiChat3Line };
    case "update":
      return { label: "Update", color: "cyan", Icon: RiMegaphoneLine };
    case "team_invite":
      return { label: "Team invite", color: "orange", Icon: RiTeamLine };
    default:
      return { label: "Scan", color: "lime", Icon: RiRadarLine };
  }
}

function priorityColor(priority: string): ChipColor {
  if (priority === "critical") return "rose";
  if (priority === "high") return "orange";
  if (priority === "low") return "neutral";
  return "soft";
}

function notifyNavBadge(unreadCount?: number) {
  window.dispatchEvent(
    new CustomEvent("veritas:notifications-changed", {
      detail: typeof unreadCount === "number" ? { unread_count: unreadCount } : {},
    }),
  );
}

/** Dedicated User Notifications & Scan Alerts Inbox (`/user/notifications`). */
export function UserNotificationsPage() {
  const outlet = useOutletContext<ShellContext>();
  const [data, setData] = useState<NotificationListResponse | null>(null);
  const [prefs, setPrefs] = useState<NotificationPreferences>(DEFAULT_PREFS);
  const [prefsSaving, setPrefsSaving] = useState(false);
  const [showPrefs, setShowPrefs] = useState(false);
  const [tab, setTab] = useState<FilterTab>("all");
  const [query, setQuery] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    const [listRes, prefsRes] = await Promise.all([
      api<NotificationListResponse>("/workspace/notifications?limit=150"),
      api<{ preferences: NotificationPreferences }>("/workspace/notification-preferences").catch(() => ({
        preferences: DEFAULT_PREFS,
      })),
    ]);
    setData(listRes);
    setPrefs({ ...DEFAULT_PREFS, ...prefsRes.preferences });
    notifyNavBadge(listRes.unread_count);
  }, []);

  useEffect(() => {
    loadAll().catch((err: Error) => setError(err.message || "Could not load notifications."));
  }, [loadAll]);

  useWorkspaceWs(
    true,
    () => {},
    undefined,
    (ev) => {
      if (
        ev.type === "notification_created" ||
        ev.type === "notifications_unread_count" ||
        ev.type === "project_members_updated"
      ) {
        loadAll().catch(() => {});
      }
    },
  );

  const items = data?.items || [];
  const counts = data?.category_counts || {};
  const unreadCount = data?.unread_count ?? 0;

  const pendingInvitesCount = useMemo(
    () =>
      items.filter(
        (n) =>
          n.category === "team_invite" &&
          String(n.metadata?.invite_status || "") === "pending",
      ).length,
    [items],
  );

  const alertsCount = counts.alert || 0;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((n) => {
      if (tab === "unread" && n.read_at) return false;
      if (tab !== "all" && tab !== "unread" && n.category !== tab) return false;
      if (!q) return true;
      return (
        n.title.toLowerCase().includes(q) ||
        n.body.toLowerCase().includes(q) ||
        (n.sender?.display_name || "").toLowerCase().includes(q) ||
        (n.sender?.username || "").toLowerCase().includes(q)
      );
    });
  }, [items, tab, query]);

  async function markRead(n: AppNotificationItem) {
    if (n.read_at) return;
    setBusyId(n.id);
    setError(null);
    try {
      const res = await api<{ notification: AppNotificationItem }>(`/workspace/notifications/${n.id}/read`, {
        method: "PATCH",
      });
      setData((prev) => {
        if (!prev) return prev;
        const nextUnread = Math.max(0, prev.unread_count - 1);
        notifyNavBadge(nextUnread);
        return {
          ...prev,
          unread_count: nextUnread,
          items: prev.items.map((x) => (x.id === n.id ? res.notification : x)),
        };
      });
    } catch (err) {
      setError((err as Error).message || "Could not mark notification as read.");
    } finally {
      setBusyId(null);
    }
  }

  async function markAllRead() {
    setBulkBusy(true);
    setError(null);
    try {
      await api("/workspace/notifications/read-all", { method: "POST" });
      await loadAll();
    } catch (err) {
      setError((err as Error).message || "Could not mark all notifications as read.");
    } finally {
      setBulkBusy(false);
    }
  }

  async function dismissNotification(id: string) {
    setBusyId(id);
    setError(null);
    try {
      await api(`/workspace/notifications/${id}`, { method: "DELETE" });
      await loadAll();
    } catch (err) {
      setError((err as Error).message || "Could not dismiss notification.");
    } finally {
      setBusyId(null);
    }
  }

  async function respondToInvite(n: AppNotificationItem, decision: "accepted" | "declined") {
    const projectId = String(n.project_id || n.metadata?.project_id || "");
    if (!projectId) return;
    setBusyId(n.id);
    setError(null);
    setStatusNotice(null);
    try {
      await api(`/workspace/projects/${projectId}/members/respond`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      setStatusNotice(
        decision === "accepted"
          ? "Invitation accepted — the project is now available in your workspace."
          : "Invitation declined.",
      );
      await loadAll();
    } catch (err) {
      setError((err as Error).message || "Could not respond to invitation.");
    } finally {
      setBusyId(null);
    }
  }

  async function updatePref(key: keyof NotificationPreferences, nextVal: boolean) {
    const optimistic = { ...prefs, [key]: nextVal };
    setPrefs(optimistic);
    setPrefsSaving(true);
    setError(null);
    try {
      const res = await api<{ preferences: NotificationPreferences }>("/workspace/notification-preferences", {
        method: "PUT",
        body: JSON.stringify({ [key]: nextVal }),
      });
      setPrefs({ ...DEFAULT_PREFS, ...res.preferences });
    } catch (err) {
      setPrefs(prefs);
      setError((err as Error).message || "Could not save notification preferences.");
    } finally {
      setPrefsSaving(false);
    }
  }

  if (!data && !error) {
    return (
      <main id="main-content" className="min-w-0 flex-1 bg-background-full px-4 py-6 sm:px-6 lg:px-8">
        <LoadingMark fullPage label="Loading notifications…" />
      </main>
    );
  }

  const statItems: BuiStatItem[] = [
    { label: "Total notifications", value: data?.total ?? 0, icon: RiNotification3Line },
    {
      label: "Unread inbox",
      value: unreadCount,
      delta: unreadCount > 0 ? "Needs review" : "All caught up",
      deltaColor: unreadCount > 0 ? "orange" : "lime",
      icon: RiChat3Line,
    },
    {
      label: "Security alerts",
      value: alertsCount,
      deltaColor: alertsCount > 0 ? "rose" : "neutral",
      icon: RiAlarmWarningLine,
    },
    {
      label: "Pending invites",
      value: pendingInvitesCount,
      delta: pendingInvitesCount > 0 ? "Action required" : undefined,
      deltaColor: pendingInvitesCount > 0 ? "purple" : "neutral",
      icon: RiTeamLine,
    },
  ];

  const tabs: Array<{ key: FilterTab; label: string; count: number }> = [
    { key: "all", label: "All", count: items.length },
    { key: "unread", label: "Unread", count: unreadCount },
    { key: "alert", label: "Alerts", count: counts.alert || 0 },
    { key: "update", label: "Updates", count: counts.update || 0 },
    { key: "message", label: "Messages", count: counts.message || 0 },
    { key: "promotion", label: "Promotions", count: counts.promotion || 0 },
    { key: "scan", label: "Scan activity", count: counts.scan || 0 },
    { key: "team_invite", label: "Team invites", count: counts.team_invite || 0 },
  ];

  return (
    <main id="main-content" className="min-w-0 flex-1 bg-background-full px-4 py-6 sm:px-6 lg:px-8">
      <div className="projects-wrap flex flex-col gap-5">
        <BuiPageHeader
          title={
            <>
              <span>Notifications</span>
              {unreadCount > 0 ? <Counter color="primary">{unreadCount} unread</Counter> : null}
            </>
          }
          subtitle="Scan activity, security alerts, admin announcements, promotions, direct messages, and team invitations."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <BuiButton
                type="button"
                variant="secondary"
                leadingIcon={RiEqualizerLine}
                aria-expanded={showPrefs}
                onClick={() => setShowPrefs((v) => !v)}
              >
                {showPrefs ? "Hide scan alert rules" : "Notify on scan rules"}
              </BuiButton>
              <BuiButton
                type="button"
                variant="primary"
                leadingIcon={RiCheckDoubleLine}
                disabled={bulkBusy || unreadCount === 0}
                onClick={() => void markAllRead()}
              >
                {bulkBusy ? "Marking…" : "Mark all read"}
              </BuiButton>
            </div>
          }
          onOpenMobileNav={outlet?.onOpenMobileNav}
        />

        {error ? (
          <div className="notice error !m-0" role="alert">
            {error}
          </div>
        ) : null}

        {statusNotice ? (
          <div className="notice success !m-0" role="status">
            {statusNotice}
          </div>
        ) : null}

        <BuiStatRow items={statItems} />

        {showPrefs ? (
          <section className="overflow-hidden rounded-xl border border-separator-border bg-background-primary-default shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border bg-background-secondary-default/70 px-4 py-3">
              <div>
                <h2 className="m-0 text-body-semibold text-text-primary">Notify on scan &amp; delivery rules</h2>
                <p className="m-0 text-caption-1-regular text-text-secondary">
                  Control when VERITAS notifies you during repository scans and admin broadcasts.
                </p>
              </div>
              {prefsSaving ? (
                <Chip variant="caption" color="blue">
                  Saving…
                </Chip>
              ) : (
                <Chip variant="caption" color="lime">
                  Synced
                </Chip>
              )}
            </div>
            <div className="grid grid-cols-1 divide-y divide-separator-border lg:grid-cols-2 lg:divide-x lg:divide-y-0">
              <div className="divide-y divide-separator-border">
                {[
                  {
                    key: "notify_on_scan_started" as const,
                    title: "Scan started",
                    desc: "Alert immediately when a manual or push webhook scan begins.",
                  },
                  {
                    key: "notify_on_scan_completed" as const,
                    title: "Scan completed",
                    desc: "Deliver finding totals and report link once scanning finishes.",
                  },
                  {
                    key: "notify_on_scan_failed" as const,
                    title: "Scan failed or blocked",
                    desc: "Alert if a clone error, engine failure, or policy gate fails.",
                  },
                  {
                    key: "notify_on_critical_findings" as const,
                    title: "Critical & CISA KEV risk alerts",
                    desc: "High-priority alert whenever critical or actively exploited CVEs appear.",
                  },
                ].map((item) => (
                  <div key={item.key} className="flex items-center justify-between gap-4 px-4 py-3">
                    <div className="min-w-0">
                      <span id={`notif-pref-${item.key}`} className="block text-body-2-semibold text-text-primary">
                        {item.title}
                      </span>
                      <span className="text-caption-1-regular text-text-tertiary">{item.desc}</span>
                    </div>
                    <BuiSwitch
                      checked={prefs[item.key]}
                      onChange={(next) => void updatePref(item.key, next)}
                      ariaLabelledBy={`notif-pref-${item.key}`}
                    />
                  </div>
                ))}
              </div>
              <div className="divide-y divide-separator-border">
                {[
                  {
                    key: "receive_admin_alerts" as const,
                    title: "Platform security alerts",
                    desc: "Important advisories and urgent operational notices from administrators.",
                  },
                  {
                    key: "receive_admin_updates" as const,
                    title: "Platform product updates",
                    desc: "New engine releases, compliance capabilities, and release notes.",
                  },
                  {
                    key: "receive_admin_promotions" as const,
                    title: "Promotions & announcements",
                    desc: "Feature highlights, events, and optional promotional announcements.",
                  },
                ].map((item) => (
                  <div key={item.key} className="flex items-center justify-between gap-4 px-4 py-3">
                    <div className="min-w-0">
                      <span id={`notif-pref-${item.key}`} className="block text-body-2-semibold text-text-primary">
                        {item.title}
                      </span>
                      <span className="text-caption-1-regular text-text-tertiary">{item.desc}</span>
                    </div>
                    <BuiSwitch
                      checked={prefs[item.key]}
                      onChange={(next) => void updatePref(item.key, next)}
                      ariaLabelledBy={`notif-pref-${item.key}`}
                    />
                  </div>
                ))}
              </div>
            </div>
          </section>
        ) : null}

        {/* Filter bar + Search */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Notification categories">
            {tabs.map((t) => {
              const active = tab === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setTab(t.key)}
                  className={cx(
                    "inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-full border px-3 text-body-2-medium transition-colors",
                    active
                      ? "border-accent-500 bg-accent-500 text-white"
                      : "border-border-button-default bg-background-primary-default text-text-secondary hover:border-border-button-hover hover:text-text-primary",
                  )}
                >
                  <span>{t.label}</span>
                  {t.count > 0 ? (
                    <span
                      className={cx(
                        "rounded-full px-1.5 py-px text-[11px] font-semibold tabular-nums",
                        active ? "bg-white/20 text-white" : "bg-background-tertiary-default text-text-secondary",
                      )}
                    >
                      {t.count}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>

          <BuiSearchPill
            value={query}
            onChange={setQuery}
            placeholder="Filter notifications…"
            ariaLabel="Filter notifications"
          />
        </div>

        {/* Notifications List */}
        <section className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default shadow-xs">
          {filtered.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
              <RiNotification3Line className="size-8 text-text-tertiary" aria-hidden />
              <p className="m-0 text-body-semibold text-text-primary">No notifications here</p>
              <p className="m-0 max-w-md text-body-2-regular text-text-secondary">
                {tab === "unread"
                  ? "You're all caught up — every notification has been read."
                  : "Scan activity, team invites, alerts, and admin updates will show up here in real time."}
              </p>
            </div>
          ) : (
            <ul className="m-0 list-none divide-y divide-separator-border p-0">
              {filtered.map((n) => {
                const meta = categoryMeta(n.category);
                const CatIcon = meta.Icon;
                const unread = !n.read_at;
                const inviteStatus =
                  n.category === "team_invite" ? String(n.metadata?.invite_status || "") : "";
                const isPendingInvite = inviteStatus === "pending";
                const actionUrl = n.action_url;
                const isExternal = Boolean(actionUrl && /^https?:\/\//i.test(actionUrl));
                const senderLabel = n.sender
                  ? n.sender.username
                    ? `${n.sender.display_name} (@${n.sender.username})`
                    : n.sender.display_name
                  : null;

                return (
                  <li
                    key={n.id}
                    className={cx(
                      "flex flex-col gap-3 px-4 py-3.5 transition-colors sm:flex-row sm:items-start sm:justify-between",
                      unread ? "bg-accent-50/25 dark:bg-accent-950/15" : "bg-transparent",
                    )}
                  >
                    <div className="flex min-w-0 items-start gap-3">
                      <span className="relative mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-xl border border-separator-border bg-background-secondary-default text-text-primary">
                        {n.sender?.avatar ? (
                          <img src={avatarUrl(n.sender.avatar)} alt="" className="size-full rounded-xl object-cover" />
                        ) : (
                          <CatIcon className="size-4 text-accent-500" aria-hidden />
                        )}
                        {unread ? (
                          <span
                            aria-label="Unread"
                            className="absolute -right-0.5 -top-0.5 size-2.5 rounded-full bg-accent-500 ring-2 ring-background-primary-default"
                          />
                        ) : null}
                      </span>

                      <div className="flex min-w-0 flex-col gap-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Chip variant="caption" color={meta.color}>
                            {meta.label}
                          </Chip>
                          {n.priority && n.priority !== "normal" ? (
                            <Chip variant="caption" color={priorityColor(n.priority)} className="uppercase">
                              {n.priority}
                            </Chip>
                          ) : null}
                          {n.category === "team_invite" && inviteStatus ? (
                            <Chip
                              variant="caption"
                              color={
                                inviteStatus === "accepted"
                                  ? "lime"
                                  : inviteStatus === "declined"
                                    ? "rose"
                                    : "yellow"
                              }
                              className="capitalize"
                            >
                              {inviteStatus}
                            </Chip>
                          ) : null}
                          <span className="text-caption-1-regular text-text-tertiary">
                            {n.created_at ? formatLocalDateTime(n.created_at) : ""}
                          </span>
                        </div>

                        <h3 className="m-0 text-body-semibold text-text-primary">{n.title}</h3>
                        {n.body ? (
                          <p className="m-0 max-w-3xl text-body-2-regular leading-relaxed text-text-secondary">
                            {n.body}
                          </p>
                        ) : null}
                        {senderLabel ? (
                          <span className="text-caption-1-regular text-text-tertiary">
                            From {senderLabel}
                            {n.sender?.role === "admin" ? " · Administrator" : ""}
                          </span>
                        ) : null}
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2 sm:justify-end">
                      {isPendingInvite ? (
                        <>
                          {n.project_id ? (
                            <Link
                              to={`/user/invites/${n.project_id}`}
                              className="inline-flex h-7 items-center gap-1 rounded-md border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-accent-500 no-underline hover:bg-background-secondary-default"
                            >
                              <span>Review</span>
                              <RiArrowRightUpLine className="size-3.5" aria-hidden />
                            </Link>
                          ) : null}
                          <BuiButton
                            type="button"
                            variant="primary"
                            size="small"
                            leadingIcon={RiCheckLine}
                            disabled={busyId === n.id}
                            onClick={() => void respondToInvite(n, "accepted")}
                          >
                            Accept
                          </BuiButton>
                          <BuiButton
                            type="button"
                            variant="secondary"
                            size="small"
                            leadingIcon={RiCloseLine}
                            disabled={busyId === n.id}
                            onClick={() => void respondToInvite(n, "declined")}
                          >
                            Decline
                          </BuiButton>
                        </>
                      ) : actionUrl ? (
                        isExternal ? (
                          <a
                            href={actionUrl}
                            target="_blank"
                            rel="noreferrer"
                            onClick={() => void markRead(n)}
                            className="inline-flex h-7 items-center gap-1 rounded-md border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-accent-500 no-underline hover:bg-background-secondary-default"
                          >
                            <span>{n.action_label || "Open"}</span>
                            <RiArrowRightUpLine className="size-3.5" aria-hidden />
                          </a>
                        ) : (
                          <Link
                            to={actionUrl}
                            onClick={() => void markRead(n)}
                            className="inline-flex h-7 items-center gap-1 rounded-md border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-accent-500 no-underline hover:bg-background-secondary-default"
                          >
                            <span>{n.action_label || "Open"}</span>
                            <RiArrowRightUpLine className="size-3.5" aria-hidden />
                          </Link>
                        )
                      ) : null}

                      {unread ? (
                        <BuiButton
                          type="button"
                          variant="ghost"
                          size="xs"
                          disabled={busyId === n.id}
                          onClick={() => void markRead(n)}
                        >
                          Mark read
                        </BuiButton>
                      ) : null}

                      <button
                        type="button"
                        aria-label="Dismiss notification"
                        disabled={busyId === n.id}
                        onClick={() => void dismissNotification(n.id)}
                        className="inline-flex size-7 cursor-pointer items-center justify-center rounded-md border border-transparent text-text-tertiary hover:border-border-button-default hover:text-text-primary disabled:opacity-50"
                      >
                        <RiDeleteBinLine className="size-3.5" aria-hidden />
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>
    </main>
  );
}
