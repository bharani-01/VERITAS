import { useCallback, useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  RiAlarmWarningLine,
  RiArrowRightUpLine,
  RiChat3Line,
  RiCheckDoubleLine,
  RiGiftLine,
  RiMegaphoneLine,
  RiNotification3Line,
  RiRadarLine,
  RiTeamLine,
} from "@remixicon/react";
import { cx } from "@/utils/cx";
import { Chip, type ChipColor } from "../components/boardui/Chip";
import { api } from "../lib/api";
import { avatarUrl } from "../lib/avatars";
import { formatLocalDateTime } from "../lib/time";
import { useWorkspaceWs } from "../lib/useWorkspaceWs";
import type { AppNotificationItem, NotificationListResponse } from "../lib/workspace";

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

function resolveNotificationTarget(item: AppNotificationItem): { to: string; external: boolean } {
  if (item.category === "team_invite") {
    const projectId = String(item.project_id || item.metadata?.project_id || "");
    if (projectId) return { to: `/user/invites/${projectId}`, external: false };
  }
  if (item.action_url) {
    if (/^https?:\/\//i.test(item.action_url)) {
      return { to: item.action_url, external: true };
    }
    return { to: item.action_url, external: false };
  }
  if (item.project_id && item.scan_id) {
    return { to: `/user/projects/${item.project_id}/scans/${item.scan_id}`, external: false };
  }
  if (item.project_id) {
    return { to: `/user/projects/${item.project_id}`, external: false };
  }
  return { to: "/user/notifications", external: false };
}

/** Fixed top-right notification icon with hover preview & click-to-open navigation. */
export function NotificationBell({ variant = "floating" }: { variant?: "floating" | "inline" }) {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [hoverOpen, setHoverOpen] = useState(false);
  const [items, setItems] = useState<AppNotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [markingAll, setMarkingAll] = useState(false);
  const closeTimerRef = useRef<number | null>(null);
  const wrapRef = useRef<HTMLDivElement>(null);

  const loadPreview = useCallback(() => {
    api<NotificationListResponse>("/workspace/notifications?limit=8")
      .then((res) => {
        setItems(res.items || []);
        setUnreadCount(res.unread_count || 0);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadPreview();
    const onCustom = (ev: Event) => {
      const detail = (ev as CustomEvent<{ unread_count?: number }>).detail;
      if (typeof detail?.unread_count === "number") {
        setUnreadCount(detail.unread_count);
      }
      loadPreview();
    };
    window.addEventListener("veritas:notifications-changed", onCustom);
    return () => {
      window.removeEventListener("veritas:notifications-changed", onCustom);
      if (closeTimerRef.current !== null) window.clearTimeout(closeTimerRef.current);
    };
  }, [loadPreview, pathname]);

  useWorkspaceWs(
    true,
    () => {},
    undefined,
    (ev) => {
      if (ev.type === "notification_created") {
        setUnreadCount(ev.unread_count);
        setItems((prev) => [ev.notification, ...prev.filter((x) => x.id !== ev.notification.id)].slice(0, 8));
      } else if (ev.type === "notifications_unread_count") {
        setUnreadCount(ev.unread_count);
      } else if (ev.type === "project_members_updated") {
        loadPreview();
      }
    },
  );

  function cancelClose() {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  }

  function openPreview() {
    cancelClose();
    setHoverOpen(true);
    loadPreview();
  }

  function scheduleClose() {
    cancelClose();
    closeTimerRef.current = window.setTimeout(() => {
      setHoverOpen(false);
    }, 170);
  }

  async function handleItemClick(item: AppNotificationItem) {
    setHoverOpen(false);
    if (!item.read_at && item.category !== "team_invite") {
      try {
        await api(`/workspace/notifications/${item.id}/read`, { method: "PATCH" });
        const nextUnread = Math.max(0, unreadCount - 1);
        setUnreadCount(nextUnread);
        setItems((prev) =>
          prev.map((x) => (x.id === item.id ? { ...x, read_at: new Date().toISOString() } : x)),
        );
        window.dispatchEvent(
          new CustomEvent("veritas:notifications-changed", { detail: { unread_count: nextUnread } }),
        );
      } catch {
        // non-blocking
      }
    }
    const dest = resolveNotificationTarget(item);
    if (dest.external) {
      window.open(dest.to, "_blank", "noopener,noreferrer");
    } else {
      navigate(dest.to);
    }
  }

  async function handleMarkAllRead() {
    setMarkingAll(true);
    try {
      await api("/workspace/notifications/read-all", { method: "POST" });
      setUnreadCount(0);
      const nowIso = new Date().toISOString();
      setItems((prev) => prev.map((x) => (x.read_at ? x : { ...x, read_at: nowIso })));
      window.dispatchEvent(
        new CustomEvent("veritas:notifications-changed", { detail: { unread_count: 0 } }),
      );
    } catch {
      // ignore
    } finally {
      setMarkingAll(false);
    }
  }

  const onNotificationsRoute = pathname.startsWith("/user/notifications");

  return (
    <div
      ref={wrapRef}
      onMouseEnter={openPreview}
      onMouseLeave={scheduleClose}
      className={cx(
        variant === "floating" ? "fixed right-5 top-5 z-40 hidden lg:block" : "relative inline-flex lg:hidden",
      )}
    >
      <button
        type="button"
        aria-label={`Notifications${unreadCount > 0 ? ` (${unreadCount} unread)` : ""}`}
        aria-expanded={hoverOpen}
        onClick={() => {
          setHoverOpen(false);
          navigate("/user/notifications");
        }}
        className={cx(
          "relative inline-flex size-10 cursor-pointer items-center justify-center rounded-xl border transition-all outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
          onNotificationsRoute
            ? "border-accent-500 bg-accent-500 text-white shadow-card"
            : "border-border-button-default bg-background-primary-default/95 text-text-primary shadow-card backdrop-blur-md hover:border-border-button-hover hover:bg-background-secondary-default",
        )}
      >
        <RiNotification3Line className="size-5" aria-hidden />
        {unreadCount > 0 ? (
          <span className="absolute -right-1.5 -top-1.5 inline-flex min-w-[20px] items-center justify-center rounded-full bg-status-rose-text px-1.5 py-px text-[11px] font-semibold leading-tight text-white tabular-nums ring-2 ring-background-full">
            {unreadCount > 99 ? "99+" : unreadCount}
          </span>
        ) : null}
      </button>

      {hoverOpen ? (
        <div
          role="dialog"
          aria-label="Notification previews"
          onMouseEnter={openPreview}
          onMouseLeave={scheduleClose}
          className="absolute right-0 top-[calc(100%+8px)] z-50 w-[360px] max-w-[calc(100vw-24px)] overflow-hidden rounded-2xl border border-border-button-default bg-background-primary-default shadow-dropdown"
        >
          <div className="flex items-center justify-between border-b border-separator-border bg-background-secondary-default/80 px-3.5 py-2.5">
            <div className="flex items-center gap-2">
              <span className="text-body-2-semibold text-text-primary">Notifications</span>
              {unreadCount > 0 ? (
                <Chip variant="caption" color="rose" className="tabular-nums">
                  {unreadCount} unread
                </Chip>
              ) : null}
            </div>
            {unreadCount > 0 ? (
              <button
                type="button"
                disabled={markingAll}
                onClick={(e) => {
                  e.stopPropagation();
                  void handleMarkAllRead();
                }}
                className="inline-flex cursor-pointer items-center gap-1 rounded-md border-0 bg-transparent px-1.5 py-1 text-caption-1-semibold text-accent-500 hover:bg-background-tertiary-default disabled:opacity-50"
              >
                <RiCheckDoubleLine className="size-3.5" aria-hidden />
                <span>{markingAll ? "Marking…" : "Mark all read"}</span>
              </button>
            ) : null}
          </div>

          {items.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-1.5 px-4 py-8 text-center">
              <RiNotification3Line className="size-6 text-text-tertiary" aria-hidden />
              <p className="m-0 text-body-2-medium text-text-primary">No notifications yet</p>
              <p className="m-0 text-caption-1-regular text-text-tertiary">
                Scans, team invites, and admin updates will preview here.
              </p>
            </div>
          ) : (
            <ul className="m-0 max-h-[360px] list-none divide-y divide-separator-border overflow-y-auto p-0">
              {items.map((item) => {
                const meta = categoryMeta(item.category);
                const CatIcon = meta.Icon;
                const unread = !item.read_at;
                const inviteStatus = String(item.metadata?.invite_status || "");
                const isPendingInvite = item.category === "team_invite" && inviteStatus === "pending";
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => void handleItemClick(item)}
                      className={cx(
                        "flex w-full cursor-pointer items-start gap-2.5 border-0 px-3.5 py-2.5 text-left transition-colors hover:bg-background-secondary-default",
                        unread ? "bg-accent-50/25 dark:bg-accent-950/15" : "bg-transparent",
                      )}
                    >
                      <span className="relative mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-separator-border bg-background-secondary-default">
                        {item.sender?.avatar ? (
                          <img
                            src={avatarUrl(item.sender.avatar)}
                            alt=""
                            className="size-full rounded-lg object-cover"
                          />
                        ) : (
                          <CatIcon className="size-4 text-accent-500" aria-hidden />
                        )}
                        {unread ? (
                          <span className="absolute -right-0.5 -top-0.5 size-2 rounded-full bg-accent-500 ring-2 ring-background-primary-default" />
                        ) : null}
                      </span>
                      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                        <div className="flex items-center justify-between gap-2">
                          <Chip variant="caption" color={meta.color}>
                            {meta.label}
                          </Chip>
                          <span className="truncate text-[11px] text-text-tertiary">
                            {item.created_at ? formatLocalDateTime(item.created_at) : ""}
                          </span>
                        </div>
                        <span className="line-clamp-1 text-body-2-semibold text-text-primary">
                          {item.title}
                        </span>
                        {item.body ? (
                          <span className="line-clamp-2 text-caption-1-regular text-text-secondary">
                            {item.body}
                          </span>
                        ) : null}
                        {isPendingInvite ? (
                          <span className="mt-0.5 text-[11px] font-semibold text-accent-500">
                            Click to review invite (Confirm / Deny) →
                          </span>
                        ) : null}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}

          <div className="border-t border-separator-border bg-background-secondary-default/55 p-2">
            <button
              type="button"
              onClick={() => {
                setHoverOpen(false);
                navigate("/user/notifications");
              }}
              className="flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg border border-border-button-default bg-background-primary-default py-1.5 text-caption-1-semibold text-text-primary hover:bg-background-secondary-default"
            >
              <span>Open all notifications</span>
              <RiArrowRightUpLine className="size-3.5" aria-hidden />
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
