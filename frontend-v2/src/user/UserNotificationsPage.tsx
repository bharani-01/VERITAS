import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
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
import {
  AlertBanner,
  Badge,
  Button,
  ConfirmButton,
  Counter,
  EmptyState,
  KpiGrid,
  PageHeader,
  PageLoader,
  Panel,
  SearchField,
  StatusDot,
  Switch,
  Tabs,
  useToast,
  type BadgeTone,
  type KpiItem,
} from "@/design-system";
import { api } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { formatLocalDateTime } from "@/lib/time";
import { useWorkspaceWs } from "@/lib/useWorkspaceWs";
import type {
  AppNotificationItem,
  NotificationListResponse,
} from "@/lib/workspace";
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

type FilterTab = "all" | "unread" | "alert" | "update" | "message" | "promotion" | "scan" | "team_invite";

const DEFAULT_PREFS: UserNotificationPrefs = {
  notify_on_scan_started: true,
  notify_on_scan_completed: true,
  notify_on_scan_failed: true,
  notify_on_critical_findings: true,
  receive_admin_updates: true,
  receive_admin_promotions: true,
  receive_admin_alerts: true,
};

function categoryMeta(category: string): {
  label: string;
  tone: BadgeTone;
  Icon: typeof RiNotification3Line;
} {
  switch (category) {
    case "alert":
      return { label: "Alert", tone: "critical", Icon: RiAlarmWarningLine };
    case "promotion":
      return { label: "Promotion", tone: "ai", Icon: RiGiftLine };
    case "message":
      return { label: "Message", tone: "low", Icon: RiChat3Line };
    case "update":
      return { label: "Update", tone: "low", Icon: RiMegaphoneLine };
    case "team_invite":
      return { label: "Team invite", tone: "high", Icon: RiTeamLine };
    default:
      return { label: "Scan", tone: "success", Icon: RiRadarLine };
  }
}

function priorityTone(priority?: string | null): BadgeTone {
  const p = (priority || "").toLowerCase();
  if (p === "urgent" || p === "critical") return "critical";
  if (p === "high") return "high";
  return "medium";
}

/** Notification center for scan activity, admin announcements, alerts, and team invites. */
export function UserNotificationsPage() {
  useDocumentTitle("Notifications · VERITAS");
  const { push } = useToast();

  const [data, setData] = useState<NotificationListResponse | null>(null);
  const [prefs, setPrefs] = useState<UserNotificationPrefs>(DEFAULT_PREFS);
  const [prefsSaving, setPrefsSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<FilterTab>("all");
  const [query, setQuery] = useState("");
  const [showPrefs, setShowPrefs] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [notifRes, prefRes] = await Promise.all([
        api<NotificationListResponse>("/workspace/notifications?limit=150"),
        api<{ preferences: UserNotificationPrefs }>("/workspace/notification-preferences").catch(
          () => ({ preferences: DEFAULT_PREFS }),
        ),
      ]);
      setData(notifRes);
      setPrefs(prefRes.preferences || DEFAULT_PREFS);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Could not load notifications.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useWorkspaceWs(
    true,
    () => {},
    undefined,
    (ev) => {
      if (ev.type === "notification_created" || ev.type === "notifications_unread_count" || ev.type === "project_members_updated") {
        void load();
      }
    },
  );

  async function updatePref(key: keyof UserNotificationPrefs, next: boolean) {
    const previous = prefs;
    setPrefs((curr: UserNotificationPrefs) => ({ ...curr, [key]: next }));
    setPrefsSaving(true);
    try {
      const res = await api<{ preferences: UserNotificationPrefs }>("/workspace/notification-preferences", {
        method: "PUT",
        body: JSON.stringify({ [key]: next }),
      });
      setPrefs(res.preferences || { ...prefs, [key]: next });
    } catch (err) {
      setPrefs(previous);
      setError((err as Error).message || "Could not save notification rule.");
    } finally {
      setPrefsSaving(false);
    }
  }

  async function markRead(item: AppNotificationItem) {
    if (item.read_at) return;
    setBusyId(item.id);
    try {
      await api(`/workspace/notifications/${item.id}/read`, { method: "PATCH" });
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed"));
      setData((prev) =>
        prev
          ? {
              ...prev,
              unread_count: Math.max(0, (prev.unread_count || 0) - 1),
              items: prev.items.map((x) =>
                x.id === item.id ? { ...x, read_at: new Date().toISOString() } : x,
              ),
            }
          : prev,
      );
    } catch (err) {
      setError((err as Error).message || "Could not mark notification read.");
    } finally {
      setBusyId(null);
    }
  }

  async function markAllRead() {
    setBulkBusy(true);
    setError(null);
    try {
      await api("/workspace/notifications/read-all", { method: "POST" });
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed", { detail: { unread_count: 0 } }));
      push("All notifications marked as read", "success");
      await load();
    } catch (err) {
      setError((err as Error).message || "Could not mark all notifications as read.");
    } finally {
      setBulkBusy(false);
    }
  }

  async function dismissNotification(notificationId: string) {
    setBusyId(notificationId);
    setError(null);
    try {
      await api(`/workspace/notifications/${notificationId}`, { method: "DELETE" });
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed"));
      push("Notification dismissed", "info");
      setData((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.filter((x) => x.id !== notificationId),
              total: Math.max(0, (prev.total || 0) - 1),
            }
          : prev,
      );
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
    try {
      await api(`/workspace/projects/${projectId}/members/respond`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      await api(`/workspace/notifications/${n.id}/read`, { method: "PATCH" }).catch(() => null);
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed"));
      push(decision === "accepted" ? "Team invitation accepted" : "Team invitation declined", "success");
      await load();
    } catch (err) {
      setError((err as Error).message || "Could not respond to team invite.");
    } finally {
      setBusyId(null);
    }
  }

  const items = useMemo(() => data?.items || [], [data?.items]);
  const unreadCount = data?.unread_count || 0;

  const categoryCounts = useMemo(() => {
    const map: Record<string, number> = {};
    for (const item of items) {
      map[item.category] = (map[item.category] || 0) + 1;
    }
    return map;
  }, [items]);

  const alertsCount = categoryCounts.alert || 0;
  const pendingInvitesCount = useMemo(
    () =>
      items.filter(
        (n) => n.category === "team_invite" && String(n.metadata?.invite_status || "") === "pending",
      ).length,
    [items],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (tab === "unread" && item.read_at) return false;
      if (tab !== "all" && tab !== "unread" && item.category !== tab) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        (item.body || "").toLowerCase().includes(q) ||
        (item.sender?.display_name || "").toLowerCase().includes(q)
      );
    });
  }, [items, tab, query]);

  const statItems: KpiItem[] = [
    { label: "Total notifications", value: data?.total ?? 0, icon: RiNotification3Line },
    {
      label: "Unread inbox",
      value: unreadCount,
      delta: unreadCount > 0 ? "Needs review" : "All caught up",
      deltaTone: unreadCount > 0 ? "high" : "success",
      icon: RiChat3Line,
    },
    {
      label: "Security alerts",
      value: alertsCount,
      deltaTone: alertsCount > 0 ? "critical" : "neutral",
      icon: RiAlarmWarningLine,
    },
    {
      label: "Pending invites",
      value: pendingInvitesCount,
      delta: pendingInvitesCount > 0 ? "Action required" : undefined,
      deltaTone: pendingInvitesCount > 0 ? "ai" : "neutral",
      icon: RiTeamLine,
    },
  ];

  if (loading) {
    return <PageLoader label="Loading notifications…" />;
  }

  return (
    <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2.5">
            <span>Notifications</span>
            {unreadCount > 0 ? <Counter tone="primary">{unreadCount} unread</Counter> : null}
          </span>
        }
        subtitle="Scan activity, security alerts, admin announcements, promotions, direct messages, and team invitations."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              leadingIcon={RiEqualizerLine}
              aria-expanded={showPrefs}
              onClick={() => setShowPrefs((v) => !v)}
            >
              {showPrefs ? "Hide scan alert rules" : "Notify on scan rules"}
            </Button>
            <Button
              type="button"
              variant="primary"
              leadingIcon={RiCheckDoubleLine}
              loading={bulkBusy}
              disabled={unreadCount === 0}
              onClick={() => void markAllRead()}
            >
              Mark all read
            </Button>
          </div>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <KpiGrid items={statItems} />

      {showPrefs ? (
        <Panel calibrated>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
            <div>
              <h2 className="m-0 text-[15px] font-semibold text-[var(--text-primary)]">
                Notify on scan &amp; delivery rules
              </h2>
              <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-muted)]">
                Control when VERITAS notifies you during repository scans and admin broadcasts.
              </p>
            </div>
            <StatusDot
              tone={prefsSaving ? "blue" : "green"}
              pulse={prefsSaving}
              label={prefsSaving ? "Saving…" : "Synced"}
            />
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="flex flex-col divide-y divide-[var(--border-subtle)]">
              {(
                [
                  {
                    key: "notify_on_scan_started",
                    title: "Scan started",
                    desc: "Alert immediately when a manual or push webhook scan begins.",
                  },
                  {
                    key: "notify_on_scan_completed",
                    title: "Scan completed",
                    desc: "Deliver finding totals and report link once scanning finishes.",
                  },
                  {
                    key: "notify_on_scan_failed",
                    title: "Scan failed or blocked",
                    desc: "Alert if a clone error, engine failure, or policy gate fails.",
                  },
                  {
                    key: "notify_on_critical_findings",
                    title: "Critical & CISA KEV risk alerts",
                    desc: "High-priority alert whenever critical or actively exploited CVEs appear.",
                  },
                ] as const
              ).map((item) => (
                <div key={item.key} className="flex items-center justify-between gap-4 py-2.5">
                  <div className="min-w-0">
                    <span className="block text-[13px] font-semibold text-[var(--text-primary)]">
                      {item.title}
                    </span>
                    <span className="text-[12px] text-[var(--text-muted)]">{item.desc}</span>
                  </div>
                  <Switch
                    checked={prefs[item.key]}
                    onChange={(next) => void updatePref(item.key, next)}
                    ariaLabel={item.title}
                  />
                </div>
              ))}
            </div>

            <div className="flex flex-col divide-y divide-[var(--border-subtle)]">
              {(
                [
                  {
                    key: "receive_admin_alerts",
                    title: "Platform security alerts",
                    desc: "Important advisories and urgent operational notices from administrators.",
                  },
                  {
                    key: "receive_admin_updates",
                    title: "Platform product updates",
                    desc: "New engine releases, compliance capabilities, and release notes.",
                  },
                  {
                    key: "receive_admin_promotions",
                    title: "Promotions & announcements",
                    desc: "Feature highlights, events, and optional promotional announcements.",
                  },
                ] as const
              ).map((item) => (
                <div key={item.key} className="flex items-center justify-between gap-4 py-2.5">
                  <div className="min-w-0">
                    <span className="block text-[13px] font-semibold text-[var(--text-primary)]">
                      {item.title}
                    </span>
                    <span className="text-[12px] text-[var(--text-muted)]">{item.desc}</span>
                  </div>
                  <Switch
                    checked={prefs[item.key]}
                    onChange={(next) => void updatePref(item.key, next)}
                    ariaLabel={item.title}
                  />
                </div>
              ))}
            </div>
          </div>
        </Panel>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          size="sm"
          ariaLabel="Notification categories"
          value={tab}
          onChange={setTab}
          items={[
            { id: "all", label: "All", count: items.length },
            { id: "unread", label: "Unread", count: unreadCount },
            { id: "alert", label: "Alerts", count: categoryCounts.alert || 0 },
            { id: "update", label: "Updates", count: categoryCounts.update || 0 },
            { id: "message", label: "Messages", count: categoryCounts.message || 0 },
            { id: "promotion", label: "Promotions", count: categoryCounts.promotion || 0 },
            { id: "scan", label: "Scan activity", count: categoryCounts.scan || 0 },
            { id: "team_invite", label: "Team invites", count: categoryCounts.team_invite || 0 },
          ]}
        />
        <SearchField
          value={query}
          onChange={setQuery}
          placeholder="Filter notifications…"
          className="w-full sm:w-64"
        />
      </div>

      <Panel className="p-0 overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={RiNotification3Line}
              title="No notifications here"
              description={
                tab === "unread"
                  ? "You are all caught up — every notification has been read."
                  : "Scan activity, team invites, alerts, and admin updates will appear here in real time."
              }
            />
          </div>
        ) : (
          <ul className="m-0 list-none divide-y divide-[var(--border-subtle)] p-0">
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
                    unread ? "bg-[var(--bg-subtle)]/75" : "bg-transparent",
                  )}
                >
                  <div className="flex min-w-0 items-start gap-3">
                    <span className="relative mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-primary)]">
                      {n.sender?.avatar ? (
                        <img
                          src={avatarUrl(n.sender.avatar)}
                          alt=""
                          className="size-full rounded-[7px] object-cover"
                        />
                      ) : (
                        <CatIcon className="size-4 text-[var(--text-accent)]" aria-hidden="true" />
                      )}
                      {unread ? (
                        <span
                          aria-label="Unread"
                          className="v-live-ring absolute -top-1 -right-1 size-2.5 rounded-full bg-[var(--btn-primary-bg)] ring-2 ring-[var(--bg-surface)]"
                        />
                      ) : null}
                    </span>

                    <div className="flex min-w-0 flex-col gap-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge size="sm" tone={meta.tone}>
                          {meta.label}
                        </Badge>
                        {n.priority && n.priority !== "normal" ? (
                          <Badge size="sm" tone={priorityTone(n.priority)} className="uppercase">
                            {n.priority}
                          </Badge>
                        ) : null}
                        {n.category === "team_invite" && inviteStatus ? (
                          <Badge
                            size="sm"
                            tone={
                              inviteStatus === "accepted"
                                ? "success"
                                : inviteStatus === "declined"
                                  ? "critical"
                                  : "medium"
                            }
                            className="capitalize"
                          >
                            {inviteStatus}
                          </Badge>
                        ) : null}
                        <span className="text-[11.5px] text-[var(--text-muted)] tabular-nums">
                          {n.created_at ? formatLocalDateTime(n.created_at) : ""}
                        </span>
                      </div>

                      <h3 className="m-0 text-[14px] font-semibold text-[var(--text-primary)]">
                        {n.title}
                      </h3>
                      {n.body ? (
                        <p className="m-0 max-w-3xl text-[13px] leading-relaxed text-[var(--text-secondary)]">
                          {n.body}
                        </p>
                      ) : null}
                      {senderLabel ? (
                        <span className="text-[11.5px] text-[var(--text-muted)]">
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
                            className="ss-btn ss-btn--secondary ss-btn--xs inline-flex items-center gap-1 no-underline"
                          >
                            <span>Review</span>
                            <RiArrowRightUpLine className="size-3.5" aria-hidden="true" />
                          </Link>
                        ) : null}
                        <Button
                          type="button"
                          variant="primary"
                          size="xs"
                          leadingIcon={RiCheckLine}
                          loading={busyId === n.id}
                          onClick={() => void respondToInvite(n, "accepted")}
                        >
                          Accept
                        </Button>
                        <ConfirmButton
                          size="xs"
                          variant="secondary"
                          confirmLabel="Confirm decline"
                          disabled={busyId === n.id}
                          onConfirm={() => void respondToInvite(n, "declined")}
                        >
                          <RiCloseLine className="size-3.5" aria-hidden="true" />
                          Decline
                        </ConfirmButton>
                      </>
                    ) : actionUrl ? (
                      isExternal ? (
                        <a
                          href={actionUrl}
                          target="_blank"
                          rel="noreferrer"
                          onClick={() => void markRead(n)}
                          className="ss-btn ss-btn--secondary ss-btn--xs inline-flex items-center gap-1 no-underline"
                        >
                          <span>{n.action_label || "Open"}</span>
                          <RiArrowRightUpLine className="size-3.5" aria-hidden="true" />
                        </a>
                      ) : (
                        <Link
                          to={actionUrl}
                          onClick={() => void markRead(n)}
                          className="ss-btn ss-btn--secondary ss-btn--xs inline-flex items-center gap-1 no-underline"
                        >
                          <span>{n.action_label || "Open"}</span>
                          <RiArrowRightUpLine className="size-3.5" aria-hidden="true" />
                        </Link>
                      )
                    ) : null}

                    {unread ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        disabled={busyId === n.id}
                        onClick={() => void markRead(n)}
                      >
                        Mark read
                      </Button>
                    ) : null}

                    <ConfirmButton
                      size="xs"
                      variant="ghost"
                      confirmLabel="Dismiss?"
                      disabled={busyId === n.id}
                      aria-label="Dismiss notification"
                      onConfirm={() => void dismissNotification(n.id)}
                    >
                      <RiDeleteBinLine className="size-3.5" aria-hidden="true" />
                    </ConfirmButton>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
    </main>
  );
}
