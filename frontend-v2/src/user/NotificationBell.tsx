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
import { Badge, type BadgeTone } from "@/design-system";
import { api } from "@/lib/api";
import { formatLocalDateTime } from "@/lib/time";
import { useWorkspaceWs } from "@/lib/useWorkspaceWs";
import type { AppNotificationItem, NotificationListResponse } from "@/lib/workspace";
import { cx } from "@/utils/cx";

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

export function NotificationBell() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<AppNotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [markingAll, setMarkingAll] = useState(false);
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
    return () => window.removeEventListener("veritas:notifications-changed", onCustom);
  }, [loadPreview, pathname]);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (!wrapRef.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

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

  async function markAllRead() {
    if (markingAll || unreadCount === 0) return;
    setMarkingAll(true);
    try {
      await api("/workspace/notifications/read-all", { method: "POST" });
      setUnreadCount(0);
      setItems((prev) => prev.map((x) => ({ ...x, read_at: x.read_at || new Date().toISOString() })));
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed", { detail: { unread_count: 0 } }));
    } finally {
      setMarkingAll(false);
    }
  }

  async function openNotification(item: AppNotificationItem) {
    setOpen(false);
    if (!item.read_at) {
      api(`/workspace/notifications/${item.id}/read`, { method: "PATCH" })
        .then(() => window.dispatchEvent(new CustomEvent("veritas:notifications-changed")))
        .catch(() => {});
    }
    const target = resolveNotificationTarget(item);
    if (target.external) {
      window.open(target.to, "_blank", "noopener,noreferrer");
    } else {
      navigate(target.to);
    }
  }

  return (
    <div className="relative" ref={wrapRef}>
      <button
        type="button"
        aria-label={unreadCount > 0 ? `Notifications (${unreadCount} unread)` : "Notifications"}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="ss-btn ss-btn--secondary ss-btn--icon-sm relative"
      >
        <RiNotification3Line className="size-4" aria-hidden="true" />
        {unreadCount > 0 ? (
          <span className="absolute -top-1.5 -right-1.5 inline-flex min-w-[18px] items-center justify-center rounded-[4px] border border-[var(--sev-crit-border)] bg-[var(--btn-danger-bg)] px-1 font-mono text-[10px] leading-tight font-bold text-white tabular-nums">
            {unreadCount > 99 ? "99+" : unreadCount}
          </span>
        ) : null}
      </button>

      {open ? (
        <div
          role="dialog"
          aria-label="Recent notifications"
          className="absolute right-0 top-[calc(100%+8px)] z-50 w-[340px] max-w-[calc(100vw-24px)] overflow-hidden rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] shadow-[var(--shadow-float)]"
        >
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-3.5 py-2.5">
            <div className="flex items-center gap-2">
              <strong className="text-[13px] font-bold">Notifications</strong>
              {unreadCount > 0 ? <Badge tone="critical" size="sm" mono>{unreadCount} unread</Badge> : null}
            </div>
            {unreadCount > 0 ? (
              <button
                type="button"
                disabled={markingAll}
                onClick={() => void markAllRead()}
                className="inline-flex cursor-pointer items-center gap-1 rounded-[4px] border-0 bg-transparent px-1.5 py-1 text-[11.5px] font-semibold text-[var(--text-accent)] hover:bg-[var(--bg-subtle)]"
              >
                <RiCheckDoubleLine className="size-3.5" aria-hidden="true" />
                Mark all read
              </button>
            ) : null}
          </div>

          <div className="max-h-[340px] overflow-y-auto p-1.5">
            {items.length === 0 ? (
              <p className="m-0 px-3 py-8 text-center text-[12.5px] text-[var(--text-muted)]">
                No notifications yet.
              </p>
            ) : (
              items.map((item) => {
                const meta = categoryMeta(item.category);
                const Icon = meta.Icon;
                const unread = !item.read_at;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => void openNotification(item)}
                    className={cx(
                      "flex w-full cursor-pointer flex-col gap-1 rounded-[6px] border px-2.5 py-2 text-left transition-colors",
                      unread
                        ? "border-[var(--border-subtle)] bg-[var(--bg-active-row)]"
                        : "border-transparent bg-transparent hover:bg-[var(--bg-subtle)]",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <Badge size="sm" tone={meta.tone}>
                        <Icon className="size-3" aria-hidden="true" />
                        <span>{meta.label}</span>
                      </Badge>
                      <span className="text-[11px] text-[var(--text-muted)]">
                        {item.created_at ? formatLocalDateTime(item.created_at) : ""}
                      </span>
                    </div>
                    <strong className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                      {item.title}
                    </strong>
                    <span className="line-clamp-2 text-[12px] text-[var(--text-secondary)]">
                      {item.body}
                    </span>
                  </button>
                );
              })
            )}
          </div>

          <div className="border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-2">
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                navigate("/user/notifications");
              }}
              className="flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-[5px] border border-[var(--border-control)] bg-[var(--bg-surface)] py-1.5 text-[12px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
            >
              <span>Open Notification Inbox</span>
              <RiArrowRightUpLine className="size-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
