import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  RiAlarmWarningLine,
  RiArrowRightLine,
  RiArrowRightSLine,
  RiArrowRightUpLine,
  RiChat3Line,
  RiCheckDoubleLine,
  RiCheckLine,
  RiEqualizerLine,
  RiFolderShield2Line,
  RiGiftLine,
  RiGithubFill,
  RiMegaphoneLine,
  RiNotification3Line,
  RiRadarLine,
  RiTeamLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  Counter,
  EmptyState,
  PageHeader,
  PageLoader,
  Panel,
  SearchField,
  SlideDrawer,
  Spinner,
  StatusDot,
  Switch,
  Tabs,
  useToast,
  type BadgeTone,
} from "@/design-system";
import { api } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { formatLocalDateTime, formatRelativeTime } from "@/lib/time";
import { useWorkspaceWs } from "@/lib/useWorkspaceWs";
import type {
  AppNotificationItem,
  NotificationListResponse,
  PendingInviteItem,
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

type InviteStatusDetail = PendingInviteItem & {
  project_description?: string;
  responded_at?: string | null;
};

type FilterTab = "all" | "unread" | "alert" | "update" | "message" | "promotion" | "scan" | "team_invite";

const PAGE_SIZE = 20;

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
  accentClass: string;
  Icon: typeof RiNotification3Line;
} {
  switch (category) {
    case "alert":
      return { label: "Alert", accentClass: "text-[var(--sev-crit-ink)]", Icon: RiAlarmWarningLine };
    case "promotion":
      return { label: "Promotion", accentClass: "text-[var(--status-ai-ink)]", Icon: RiGiftLine };
    case "message":
      return { label: "Message", accentClass: "text-[var(--sev-low-ink)]", Icon: RiChat3Line };
    case "update":
      return { label: "Update", accentClass: "text-[var(--text-accent)]", Icon: RiMegaphoneLine };
    case "team_invite":
      return { label: "Team invite", accentClass: "text-[var(--sev-high-ink)]", Icon: RiTeamLine };
    default:
      return { label: "Scan", accentClass: "text-[var(--status-ok-ink)]", Icon: RiRadarLine };
  }
}

function inviteStatusPresentation(status: string): {
  label: string;
  tone: "yellow" | "green" | "rose" | "neutral";
  textClass: string;
} {
  if (status === "accepted") {
    return { label: "Accepted", tone: "green", textClass: "text-[var(--status-ok-ink)]" };
  }
  if (status === "declined") {
    return { label: "Declined", tone: "rose", textClass: "text-[var(--sev-crit-ink)]" };
  }
  if (status === "revoked") {
    return { label: "Revoked", tone: "neutral", textClass: "text-[var(--text-muted)]" };
  }
  return { label: "Pending response", tone: "yellow", textClass: "text-[var(--sev-high-ink)]" };
}

function priorityTone(priority?: string | null): BadgeTone {
  const p = (priority || "").toLowerCase();
  if (p === "urgent" || p === "critical") return "critical";
  if (p === "high") return "high";
  return "medium";
}

function resolveNotificationLink(n: AppNotificationItem): { to: string; label: string; external: boolean } | null {
  if (n.action_url) {
    return {
      to: n.action_url,
      label: n.action_label || "Open details",
      external: /^https?:\/\//i.test(n.action_url),
    };
  }
  if (n.project_id && n.scan_id) {
    return {
      to: `/user/projects/${n.project_id}/scans/${n.scan_id}`,
      label: "Open scan report",
      external: false,
    };
  }
  if (n.project_id) {
    return {
      to: `/user/projects/${n.project_id}`,
      label: "Open project",
      external: false,
    };
  }
  return null;
}

/** Notification center for scan activity, admin announcements, alerts, and team invites. */
export function UserNotificationsPage() {
  useDocumentTitle("Notifications · VERITAS");
  const { push } = useToast();

  const [items, setItems] = useState<AppNotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [totalCount, setTotalCount] = useState(0);
  const [filteredTotal, setFilteredTotal] = useState(0);
  const [categoryCounts, setCategoryCounts] = useState<Record<string, number>>({});
  const [hasMore, setHasMore] = useState(false);

  const [prefs, setPrefs] = useState<UserNotificationPrefs>(DEFAULT_PREFS);
  const [prefsSaving, setPrefsSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [listLoading, setListLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);

  const [tab, setTab] = useState<FilterTab>("all");
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [showPrefs, setShowPrefs] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [inviteDetail, setInviteDetail] = useState<InviteStatusDetail | null>(null);
  const [inviteLoading, setInviteLoading] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);

  const sentinelRef = useRef<HTMLDivElement | null>(null);
  const loadingMoreRef = useRef(false);
  const itemsLengthRef = useRef(0);
  itemsLengthRef.current = items.length;
  const prefsLoadedRef = useRef(false);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(query.trim()), 220);
    return () => window.clearTimeout(t);
  }, [query]);

  const buildQueryString = useCallback(
    (offset: number) => {
      const sp = new URLSearchParams();
      sp.set("limit", String(PAGE_SIZE));
      sp.set("offset", String(offset));
      if (tab === "unread") {
        sp.set("unread_only", "true");
      } else if (tab !== "all") {
        sp.set("category", tab);
      }
      if (debouncedQuery) {
        sp.set("q", debouncedQuery);
      }
      return sp.toString();
    },
    [tab, debouncedQuery],
  );

  const fetchPage = useCallback(
    async (offset: number, append: boolean) => {
      if (append) {
        if (loadingMoreRef.current) return;
        loadingMoreRef.current = true;
        setLoadingMore(true);
      } else if (prefsLoadedRef.current) {
        setListLoading(true);
      }

      try {
        const notifPromise = api<NotificationListResponse>(
          `/workspace/notifications?${buildQueryString(offset)}`,
        );
        if (!prefsLoadedRef.current) {
          const [notifRes, prefRes] = await Promise.all([
            notifPromise,
            api<{ preferences: UserNotificationPrefs }>("/workspace/notification-preferences").catch(
              () => ({ preferences: DEFAULT_PREFS }),
            ),
          ]);
          prefsLoadedRef.current = true;
          setPrefs(prefRes.preferences || DEFAULT_PREFS);
          setItems(notifRes.items || []);
          setUnreadCount(notifRes.unread_count || 0);
          setTotalCount(notifRes.total || 0);
          setFilteredTotal(notifRes.filtered_total ?? (notifRes.items?.length || 0));
          setCategoryCounts(notifRes.category_counts || {});
          setHasMore(Boolean(notifRes.has_more));
        } else {
          const notifRes = await notifPromise;
          if (append) {
            setItems((prev) => {
              const seen = new Set(prev.map((x) => x.id));
              return [...prev, ...(notifRes.items || []).filter((x) => !seen.has(x.id))];
            });
          } else {
            setItems(notifRes.items || []);
          }
          setUnreadCount(notifRes.unread_count || 0);
          setTotalCount(notifRes.total || 0);
          setFilteredTotal(notifRes.filtered_total ?? (notifRes.items?.length || 0));
          setCategoryCounts(notifRes.category_counts || {});
          setHasMore(Boolean(notifRes.has_more));
        }
        setError(null);
      } catch (err) {
        setError((err as Error).message || "Could not load notifications.");
      } finally {
        setLoading(false);
        setListLoading(false);
        setLoadingMore(false);
        loadingMoreRef.current = false;
      }
    },
    [buildQueryString],
  );

  useEffect(() => {
    void fetchPage(0, false);
  }, [fetchPage]);

  const loadMore = useCallback(() => {
    if (!hasMore || loadingMoreRef.current || listLoading || loading) return;
    void fetchPage(itemsLengthRef.current, true);
  }, [hasMore, listLoading, loading, fetchPage]);

  useEffect(() => {
    const node = sentinelRef.current;
    if (!node || !hasMore) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          loadMore();
        }
      },
      { rootMargin: "240px 0px" },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [hasMore, loadMore, items.length]);

  useWorkspaceWs(
    true,
    () => {},
    undefined,
    (ev) => {
      if (ev.type === "notification_created") {
        const created = ev.notification;
        setUnreadCount(ev.unread_count);
        setTotalCount((c) => c + 1);
        setCategoryCounts((prev) => ({
          ...prev,
          [created.category]: (prev[created.category] || 0) + 1,
        }));
        const matchesTab =
          tab === "all" ||
          (tab === "unread" && !created.read_at) ||
          tab === created.category;
        const q = debouncedQuery.toLowerCase();
        const matchesQuery =
          !q ||
          created.title.toLowerCase().includes(q) ||
          (created.body || "").toLowerCase().includes(q);
        if (matchesTab && matchesQuery) {
          setFilteredTotal((c) => c + 1);
          setItems((prev) => [created, ...prev.filter((x) => x.id !== created.id)]);
        }
      } else if (ev.type === "notifications_unread_count") {
        setUnreadCount(ev.unread_count);
      } else if (ev.type === "project_members_updated") {
        void fetchPage(0, false);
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
      const nowIso = new Date().toISOString();
      setUnreadCount((c) => Math.max(0, c - 1));
      setItems((prev) =>
        tab === "unread"
          ? prev.filter((x) => x.id !== item.id)
          : prev.map((x) => (x.id === item.id ? { ...x, read_at: nowIso } : x)),
      );
      if (tab === "unread") {
        setFilteredTotal((c) => Math.max(0, c - 1));
      }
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
      await fetchPage(0, false);
    } catch (err) {
      setError((err as Error).message || "Could not mark all notifications as read.");
    } finally {
      setBulkBusy(false);
    }
  }

  const selected = useMemo(
    () => (selectedId ? items.find((item) => item.id === selectedId) ?? null : null),
    [items, selectedId],
  );

  useEffect(() => {
    if (!selected || selected.category !== "team_invite") {
      setInviteDetail(null);
      setInviteLoading(false);
      setInviteError(null);
      return;
    }
    const projectId = String(selected.project_id || selected.metadata?.project_id || "");
    if (!projectId) {
      setInviteDetail(null);
      setInviteLoading(false);
      return;
    }
    let active = true;
    setInviteLoading(true);
    setInviteError(null);
    api<{ invite: InviteStatusDetail }>(`/workspace/projects/${projectId}/invite`)
      .then((res) => {
        if (!active) return;
        setInviteDetail(res.invite);
      })
      .catch((err: Error) => {
        if (!active) return;
        setInviteDetail(null);
        setInviteError(err.message || "Invitation is no longer active.");
      })
      .finally(() => {
        if (active) setInviteLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selected?.id, selected?.category, selected?.project_id]);

  function openNotificationDetail(item: AppNotificationItem) {
    setSelectedId(item.id);
    if (!item.read_at) {
      void markRead(item);
    }
  }

  if (loading) {
    return <PageLoader label="Loading notifications…" />;
  }

  const selectedMeta = selected ? categoryMeta(selected.category) : null;
  const selectedProjectId = selected
    ? String(selected.project_id || selected.metadata?.project_id || "")
    : "";
  const selectedInviteStatus = selected
    ? inviteDetail?.invite_status || String(selected.metadata?.invite_status || "")
    : "";
  const selectedInviteInfo = selectedInviteStatus
    ? inviteStatusPresentation(selectedInviteStatus)
    : null;
  const selectedAction =
    selected && selected.category !== "team_invite" ? resolveNotificationLink(selected) : null;

  return (
    <main className="flex w-full flex-1 flex-col gap-5 px-4 py-5 sm:px-6 lg:px-7">
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2.5">
            <span>Notifications</span>
            {unreadCount > 0 ? <Counter tone="primary">{unreadCount} unread</Counter> : null}
          </span>
        }
        subtitle="Click any notification to inspect its full details and live status."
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
            { id: "all", label: "All", count: totalCount },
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

      <Panel className="overflow-hidden p-0">
        {listLoading && items.length === 0 ? (
          <div className="flex items-center justify-center gap-2 px-6 py-12 text-[13px] text-[var(--text-muted)]">
            <Spinner size="sm" />
            <span>Loading notifications…</span>
          </div>
        ) : items.length === 0 ? (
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
          <>
            <ul className="m-0 list-none divide-y divide-[var(--border-subtle)] p-0">
              {items.map((n) => {
              const meta = categoryMeta(n.category);
              const CatIcon = meta.Icon;
              const unread = !n.read_at;
              const inviteStatus =
                n.category === "team_invite" ? String(n.metadata?.invite_status || "") : "";
              const inviteState = inviteStatus ? inviteStatusPresentation(inviteStatus) : null;
              const senderLabel = n.sender
                ? n.sender.username
                  ? `${n.sender.display_name} (@${n.sender.username})`
                  : n.sender.display_name
                : null;

              return (
                <li
                  key={n.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => openNotificationDetail(n)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      openNotificationDetail(n);
                    }
                  }}
                  className={cx(
                    "group flex cursor-pointer items-start justify-between gap-4 px-5 py-4 transition-colors hover:bg-[var(--bg-subtle)]/75 focus-visible:bg-[var(--bg-subtle)] focus-visible:outline-none",
                    unread ? "bg-[var(--bg-subtle)]/40" : "bg-transparent",
                  )}
                >
                  <div className="flex min-w-0 flex-1 items-start gap-3.5">
                    <span className="relative mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-full border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-primary)]">
                      {n.sender?.avatar ? (
                        <img
                          src={avatarUrl(n.sender.avatar)}
                          alt=""
                          className="size-full rounded-full object-cover"
                        />
                      ) : (
                        <CatIcon className={cx("size-4", meta.accentClass)} aria-hidden="true" />
                      )}
                      {unread ? (
                        <span
                          aria-label="Unread"
                          className="absolute -top-0.5 -right-0.5 size-2.5 rounded-full bg-[var(--text-accent)] ring-2 ring-[var(--bg-surface)]"
                        />
                      ) : null}
                    </span>

                    <div className="flex min-w-0 flex-1 flex-col gap-1">
                      <div className="flex flex-wrap items-center gap-2 text-[12px]">
                        <span className={cx("font-medium", meta.accentClass)}>{meta.label}</span>
                        {n.priority && n.priority !== "normal" ? (
                          <Badge size="sm" tone={priorityTone(n.priority)} className="uppercase">
                            {n.priority}
                          </Badge>
                        ) : null}
                        {inviteState ? (
                          <>
                            <span className="text-[var(--text-muted)]" aria-hidden="true">
                              ·
                            </span>
                            <span className={cx("font-medium", inviteState.textClass)}>
                              {inviteState.label}
                            </span>
                          </>
                        ) : null}
                        <span className="text-[var(--text-muted)]" aria-hidden="true">
                          ·
                        </span>
                        <span
                          title={n.created_at ? formatLocalDateTime(n.created_at) : undefined}
                          className="font-mono text-[11px] text-[var(--text-muted)] tabular-nums"
                        >
                          {n.created_at ? formatRelativeTime(n.created_at) : ""}
                        </span>
                      </div>

                      <h3
                        className={cx(
                          "m-0 text-[14px] leading-snug",
                          unread
                            ? "font-semibold text-[var(--text-primary)]"
                            : "font-medium text-[var(--text-secondary)]",
                        )}
                      >
                        {n.title}
                      </h3>

                      {n.body ? (
                        <p className="m-0 max-w-3xl text-[13px] leading-relaxed text-[var(--text-muted)]">
                          {n.body}
                        </p>
                      ) : null}

                      {senderLabel ? (
                        <span className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
                          From {senderLabel}
                          {n.sender?.role === "admin" ? " · Administrator" : ""}
                        </span>
                      ) : null}
                    </div>
                  </div>

                  <div
                    className="flex shrink-0 items-center gap-1 pt-0.5"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {unread ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        iconOnly
                        leadingIcon={RiCheckLine}
                        disabled={busyId === n.id}
                        aria-label="Mark as read"
                        title="Mark as read"
                        onClick={() => void markRead(n)}
                      />
                    ) : null}

                    <span className="ml-1 inline-flex size-6 items-center justify-center text-[var(--text-muted)] transition-transform group-hover:translate-x-0.5 group-hover:text-[var(--text-primary)]">
                      <RiArrowRightSLine className="size-4" aria-hidden="true" />
                    </span>
                  </div>
                </li>
              );
            })}
            </ul>

            <div
              ref={sentinelRef}
              className="flex items-center justify-center border-t border-[var(--border-subtle)] px-5 py-3.5 text-[12px] text-[var(--text-muted)]"
            >
              {loadingMore ? (
                <span className="inline-flex items-center gap-2">
                  <Spinner size="sm" />
                  <span>Loading older notifications…</span>
                </span>
              ) : hasMore ? (
                <button
                  type="button"
                  onClick={loadMore}
                  className="cursor-pointer border-0 bg-transparent px-2 py-1 text-[12px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                >
                  Load more ({items.length} of {filteredTotal})
                </button>
              ) : (
                <span className="font-mono text-[11px] tabular-nums">
                  Showing all {items.length} {items.length === 1 ? "notification" : "notifications"}
                </span>
              )}
            </div>
          </>
        )}
      </Panel>

      <SlideDrawer
        open={Boolean(selected)}
        onOpenChange={(isOpen) => {
          if (!isOpen) setSelectedId(null);
        }}
        title={selected?.title || "Notification"}
        subtitle={
          selected && selectedMeta
            ? `${selectedMeta.label} · ${selected.created_at ? formatLocalDateTime(selected.created_at) : ""}`
            : undefined
        }
        footer={
          selected &&
          ((selected.category === "team_invite" && selectedProjectId) || selectedAction) ? (
            <>
              {selected.category === "team_invite" && selectedProjectId ? (
                selectedInviteStatus === "pending" ? (
                  <Link
                    to={`/user/invites/${selectedProjectId}`}
                    onClick={() => setSelectedId(null)}
                    className="ss-btn ss-btn--primary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
                  >
                    <span>Review invitation</span>
                    <RiArrowRightLine className="size-3.5" aria-hidden="true" />
                  </Link>
                ) : selectedInviteStatus === "accepted" ? (
                  <Link
                    to={`/user/projects/${selectedProjectId}`}
                    onClick={() => setSelectedId(null)}
                    className="ss-btn ss-btn--primary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
                  >
                    <span>Open project</span>
                    <RiArrowRightLine className="size-3.5" aria-hidden="true" />
                  </Link>
                ) : (
                  <Link
                    to="/user/projects"
                    onClick={() => setSelectedId(null)}
                    className="ss-btn ss-btn--secondary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
                  >
                    <span>View projects</span>
                  </Link>
                )
              ) : selectedAction ? (
                selectedAction.external ? (
                  <a
                    href={selectedAction.to}
                    target="_blank"
                    rel="noreferrer"
                    className="ss-btn ss-btn--primary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
                  >
                    <span>{selectedAction.label}</span>
                    <RiArrowRightUpLine className="size-3.5" aria-hidden="true" />
                  </a>
                ) : (
                  <Link
                    to={selectedAction.to}
                    onClick={() => setSelectedId(null)}
                    className="ss-btn ss-btn--primary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
                  >
                    <span>{selectedAction.label}</span>
                    <RiArrowRightLine className="size-3.5" aria-hidden="true" />
                  </Link>
                )
              ) : null}
            </>
          ) : undefined
        }
      >
        {selected ? (
          <div className="flex flex-col gap-5">
            {selected.category === "team_invite" ? (
              <div className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/60 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11.5px] font-semibold tracking-[0.04em] text-[var(--text-muted)] uppercase">
                    Invitation Status
                  </span>
                  {inviteLoading ? (
                    <span className="inline-flex items-center gap-1.5 text-[12px] text-[var(--text-muted)]">
                      <Spinner size="sm" />
                      <span>Checking status…</span>
                    </span>
                  ) : selectedInviteInfo ? (
                    <StatusDot
                      tone={selectedInviteInfo.tone}
                      pulse={selectedInviteStatus === "pending"}
                      label={selectedInviteInfo.label}
                    />
                  ) : null}
                </div>

                {inviteLoading ? null : inviteDetail ? (
                  <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-subtle)] pt-3">
                    <div className="flex items-start gap-3">
                      <span className="flex size-9 shrink-0 items-center justify-center rounded-[7px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-accent)]">
                        <RiFolderShield2Line className="size-4" aria-hidden="true" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <strong className="text-[14px] font-semibold text-[var(--text-primary)]">
                            {inviteDetail.project_name}
                          </strong>
                          <span className="font-mono text-[11.5px] text-[var(--text-muted)] capitalize">
                            {inviteDetail.role.replace(/_/g, " ")}
                          </span>
                        </div>
                        {inviteDetail.github_repo_full_name ? (
                          <div className="mt-1 inline-flex items-center gap-1.5 font-mono text-[12px] text-[var(--text-muted)]">
                            <RiGithubFill className="size-3.5" aria-hidden="true" />
                            <span>{inviteDetail.github_repo_full_name}</span>
                          </div>
                        ) : null}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-2 text-[12px] text-[var(--text-muted)] sm:grid-cols-2">
                      <div>
                        <span className="block text-[11px] uppercase tracking-[0.04em]">Invited</span>
                        <span className="font-mono text-[var(--text-secondary)]">
                          {formatLocalDateTime(inviteDetail.invited_at)}
                        </span>
                      </div>
                      {inviteDetail.responded_at ? (
                        <div>
                          <span className="block text-[11px] uppercase tracking-[0.04em]">Responded</span>
                          <span className="font-mono text-[var(--text-secondary)]">
                            {formatLocalDateTime(inviteDetail.responded_at)}
                          </span>
                        </div>
                      ) : null}
                    </div>
                  </div>
                ) : inviteError ? (
                  <p className="m-0 mt-2 text-[12.5px] text-[var(--text-muted)]">{inviteError}</p>
                ) : null}
              </div>
            ) : null}

            <div className="flex flex-col gap-2">
              <span className="text-[11.5px] font-semibold tracking-[0.04em] text-[var(--text-muted)] uppercase">
                Message
              </span>
              <p className="m-0 text-[13.5px] leading-relaxed text-[var(--text-primary)]">
                {selected.body || selected.title}
              </p>
            </div>

            {selected.sender ? (
              <div className="flex items-center gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/40 p-3.5">
                <img
                  src={avatarUrl(selected.sender.avatar || "slate")}
                  alt={selected.sender.display_name}
                  className="size-9 rounded-full border border-[var(--border-subtle)] object-cover"
                />
                <div className="min-w-0">
                  <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                    {selected.sender.display_name}
                    {selected.sender.username ? (
                      <span className="ml-1.5 font-mono text-[12px] font-normal text-[var(--text-muted)]">
                        @{selected.sender.username}
                      </span>
                    ) : null}
                  </div>
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    {selected.sender.role === "admin" ? "Platform Administrator" : "Workspace Member"}
                  </div>
                </div>
              </div>
            ) : null}

            <dl className="m-0 grid grid-cols-2 gap-3 border-t border-[var(--border-subtle)] pt-4 text-[12px]">
              <div>
                <dt className="text-[11px] font-semibold tracking-[0.04em] text-[var(--text-muted)] uppercase">
                  Category
                </dt>
                <dd className="m-0 mt-1 text-[var(--text-primary)]">
                  {selectedMeta?.label || selected.category}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] font-semibold tracking-[0.04em] text-[var(--text-muted)] uppercase">
                  Read status
                </dt>
                <dd className="m-0 mt-1 text-[var(--text-primary)]">
                  {selected.read_at ? `Read · ${formatLocalDateTime(selected.read_at)}` : "Unread"}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] font-semibold tracking-[0.04em] text-[var(--text-muted)] uppercase">
                  Received
                </dt>
                <dd className="m-0 mt-1 font-mono text-[var(--text-secondary)]">
                  {selected.created_at ? formatLocalDateTime(selected.created_at) : "—"}
                </dd>
              </div>
              {selected.priority && selected.priority !== "normal" ? (
                <div>
                  <dt className="text-[11px] font-semibold tracking-[0.04em] text-[var(--text-muted)] uppercase">
                    Priority
                  </dt>
                  <dd className="m-0 mt-1 uppercase text-[var(--text-primary)]">
                    {selected.priority}
                  </dd>
                </div>
              ) : null}
            </dl>
          </div>
        ) : null}
      </SlideDrawer>
    </main>
  );
}
