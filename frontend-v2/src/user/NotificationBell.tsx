import { useCallback, useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  RiAlarmWarningLine,
  RiArrowRightLine,
  RiChat3Line,
  RiCheckDoubleLine,
  RiGiftLine,
  RiMegaphoneLine,
  RiNotification3Line,
  RiRadarLine,
  RiTeamLine,
} from "@remixicon/react";
import { api } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { formatLocalDateTime, formatRelativeTime } from "@/lib/time";
import { useWorkspaceWs } from "@/lib/useWorkspaceWs";
import type { AppNotificationItem, NotificationListResponse } from "@/lib/workspace";
import { cx } from "@/utils/cx";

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

function inviteStateLabel(status: string): string | null {
  if (status === "pending") return "Pending response";
  if (status === "accepted") return "Accepted";
  if (status === "declined") return "Declined";
  if (status === "revoked") return "Revoked";
  return null;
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
          <span className="absolute -top-1 -right-1 inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-[var(--btn-danger-bg)] px-1 font-mono text-[9.5px] leading-none font-bold text-white tabular-nums ring-2 ring-[var(--bg-surface)]">
            {unreadCount > 99 ? "99+" : unreadCount}
          </span>
        ) : null}
      </button>

      {open ? (
        <div
          role="dialog"
          aria-label="Recent notifications"
          className="absolute right-0 top-[calc(100%+8px)] z-50 w-[372px] max-w-[calc(100vw-24px)] overflow-hidden rounded-[10px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-[var(--shadow-float)]"
        >
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-4 py-3">
            <div className="flex items-baseline gap-2">
              <strong className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text-primary)]">
                Notifications
              </strong>
              {unreadCount > 0 ? (
                <span className="font-mono text-[11px] font-medium text-[var(--text-muted)] tabular-nums">
                  {unreadCount} unread
                </span>
              ) : null}
            </div>
            {unreadCount > 0 ? (
              <button
                type="button"
                disabled={markingAll}
                onClick={() => void markAllRead()}
                className="inline-flex cursor-pointer items-center gap-1 rounded-[5px] border-0 bg-transparent px-2 py-1 text-[11.5px] font-medium text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] disabled:opacity-50"
              >
                <RiCheckDoubleLine className="size-3.5" aria-hidden="true" />
                <span>Mark all read</span>
              </button>
            ) : null}
          </div>

          <div className="max-h-[380px] overflow-y-auto divide-y divide-[var(--border-subtle)]/70 [scrollbar-width:thin]">
            {items.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-1.5 px-6 py-10 text-center">
                <RiNotification3Line className="size-5 text-[var(--text-muted)]" aria-hidden="true" />
                <p className="m-0 text-[12.5px] font-medium text-[var(--text-secondary)]">
                  No notifications yet
                </p>
                <p className="m-0 text-[11.5px] text-[var(--text-muted)]">
                  Scan updates and team invites will show up here.
                </p>
              </div>
            ) : (
              items.map((item) => {
                const meta = categoryMeta(item.category);
                const Icon = meta.Icon;
                const unread = !item.read_at;
                const inviteLabel =
                  item.category === "team_invite"
                    ? inviteStateLabel(String(item.metadata?.invite_status || ""))
                    : null;

                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => void openNotification(item)}
                    className={cx(
                      "group flex w-full cursor-pointer items-start gap-3 border-0 px-4 py-3 text-left transition-colors hover:bg-[var(--bg-subtle)]/80",
                      unread ? "bg-[var(--bg-subtle)]/40" : "bg-transparent",
                    )}
                  >
                    <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-full border border-[var(--border-subtle)] bg-[var(--bg-subtle)]">
                      {item.sender?.avatar ? (
                        <img
                          src={avatarUrl(item.sender.avatar)}
                          alt=""
                          className="size-full rounded-full object-cover"
                        />
                      ) : (
                        <Icon className={cx("size-3.5", meta.accentClass)} aria-hidden="true" />
                      )}
                    </span>

                    <div className="min-w-0 flex-1">
                      <div className="flex items-start justify-between gap-2">
                        <strong
                          className={cx(
                            "truncate text-[12.5px] leading-snug",
                            unread ? "font-semibold text-[var(--text-primary)]" : "font-medium text-[var(--text-secondary)]",
                          )}
                        >
                          {item.title}
                        </strong>
                        <span
                          title={item.created_at ? formatLocalDateTime(item.created_at) : undefined}
                          className="shrink-0 font-mono text-[10.5px] text-[var(--text-muted)] tabular-nums"
                        >
                          {item.created_at ? formatRelativeTime(item.created_at) : ""}
                        </span>
                      </div>

                      {item.body ? (
                        <p className="m-0 mt-0.5 line-clamp-2 text-[12px] leading-relaxed text-[var(--text-muted)]">
                          {item.body}
                        </p>
                      ) : null}

                      <div className="mt-1 flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
                        <span>{meta.label}</span>
                        {inviteLabel ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span
                              className={cx(
                                "font-medium",
                                String(item.metadata?.invite_status || "") === "accepted"
                                  ? "text-[var(--status-ok-ink)]"
                                  : String(item.metadata?.invite_status || "") === "declined" ||
                                      String(item.metadata?.invite_status || "") === "revoked"
                                    ? "text-[var(--sev-crit-ink)]"
                                    : "text-[var(--sev-high-ink)]",
                              )}
                            >
                              {inviteLabel}
                            </span>
                          </>
                        ) : null}
                      </div>
                    </div>

                    {unread ? (
                      <span
                        aria-label="Unread"
                        className="mt-2 size-1.5 shrink-0 rounded-full bg-[var(--text-accent)]"
                      />
                    ) : null}
                  </button>
                );
              })
            )}
          </div>

          <button
            type="button"
            onClick={() => {
              setOpen(false);
              navigate("/user/notifications");
            }}
            className="flex w-full cursor-pointer items-center justify-between border-0 border-t border-[var(--border-subtle)] bg-transparent px-4 py-2.5 text-[12px] font-medium text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
          >
            <span>Open notification inbox</span>
            <RiArrowRightLine className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
          </button>
        </div>
      ) : null}
    </div>
  );
}
