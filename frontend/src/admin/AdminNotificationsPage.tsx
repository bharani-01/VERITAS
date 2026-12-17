import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useOutletContext } from "react-router-dom";
import {
  RiAlarmWarningLine,
  RiChat3Line,
  RiCheckDoubleLine,
  RiCloseLine,
  RiGiftLine,
  RiMegaphoneLine,
  RiNotification3Line,
  RiSearchLine,
  RiSendPlaneLine,
} from "@remixicon/react";
import { cx } from "@/utils/cx";
import { LoadingMark } from "../components/LoadingMark";
import { BuiButton } from "../components/boardui/Button";
import { Chip, Counter, type ChipColor } from "../components/boardui/Chip";
import { BuiPageHeader, BuiStatRow, type BuiStatItem } from "../components/boardui/MarketingWidgets";
import { BuiSwitch } from "../components/boardui/Switch";
import { api, type User } from "../lib/api";
import { avatarUrl } from "../lib/avatars";
import { formatLocalDateTime } from "../lib/time";
import type { AdminNotificationHistoryItem } from "../lib/workspace";

type ShellContext = { onOpenMobileNav?: () => void };

type BroadcastCategory = "update" | "promotion" | "alert" | "message";
type BroadcastPriority = "low" | "normal" | "high" | "critical";

const CATEGORY_OPTIONS: Array<{
  id: BroadcastCategory;
  label: string;
  desc: string;
  color: ChipColor;
  Icon: typeof RiMegaphoneLine;
}> = [
  { id: "update", label: "Update", desc: "Product & security release notes", color: "cyan", Icon: RiMegaphoneLine },
  { id: "promotion", label: "Promotion", desc: "Announcements & feature highlights", color: "purple", Icon: RiGiftLine },
  { id: "alert", label: "Alert", desc: "Urgent operational or security notice", color: "rose", Icon: RiAlarmWarningLine },
  { id: "message", label: "Message", desc: "Direct message or team communication", color: "blue", Icon: RiChat3Line },
];

/** Dedicated Admin Notifications Studio (`/admin/notifications`). Never mounted inside user shell. */
export function AdminNotificationsPage() {
  const outlet = useOutletContext<ShellContext>();
  const [category, setCategory] = useState<BroadcastCategory>("update");
  const [priority, setPriority] = useState<BroadcastPriority>("normal");
  const [audience, setAudience] = useState<"all" | "selected">("all");
  const [userSearch, setUserSearch] = useState("");
  const [userResults, setUserResults] = useState<User[]>([]);
  const [searchingUsers, setSearchingUsers] = useState(false);
  const [selectedUsers, setSelectedUsers] = useState<User[]>([]);
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [actionUrl, setActionUrl] = useState("");
  const [actionLabel, setActionLabel] = useState("");
  const [sendEmail, setSendEmail] = useState(false);

  const [history, setHistory] = useState<AdminNotificationHistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    const res = await api<{ items: AdminNotificationHistoryItem[] }>("/admin/notifications/history");
    setHistory(res.items || []);
  }, []);

  useEffect(() => {
    loadHistory()
      .catch((err: Error) => setError(err.message || "Could not load notification history."))
      .finally(() => setLoading(false));
  }, [loadHistory]);

  useEffect(() => {
    if (audience !== "selected") return;
    const q = userSearch.trim();
    if (!q) {
      setUserResults([]);
      return;
    }
    let cancelled = false;
    setSearchingUsers(true);
    const t = window.setTimeout(() => {
      api<{ items: User[] }>(`/admin/users?q=${encodeURIComponent(q)}&account_status=active&page_size=8`)
        .then((res) => {
          if (!cancelled) setUserResults(res.items || []);
        })
        .catch(() => {
          if (!cancelled) setUserResults([]);
        })
        .finally(() => {
          if (!cancelled) setSearchingUsers(false);
        });
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(t);
    };
  }, [audience, userSearch]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!title.trim() || !body.trim()) {
      setError("Title and message body are required.");
      return;
    }
    if (audience === "selected" && selectedUsers.length === 0) {
      setError("Select at least one recipient when using Specific users.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await api<{
        delivered_count: number;
        skipped_opt_out: number;
        email_queued_count: number;
      }>("/admin/notifications", {
        method: "POST",
        body: JSON.stringify({
          category,
          priority,
          audience,
          user_ids: audience === "selected" ? selectedUsers.map((u) => u.id) : undefined,
          title: title.trim(),
          body: body.trim(),
          action_url: actionUrl.trim() || null,
          action_label: actionLabel.trim() || null,
          send_email: sendEmail,
        }),
      });
      setNotice(
        `Delivered in-app to ${res.delivered_count} user(s)` +
          (res.skipped_opt_out > 0 ? ` (${res.skipped_opt_out} opted out)` : "") +
          (res.email_queued_count > 0 ? ` · ${res.email_queued_count} email(s) queued` : "") +
          ".",
      );
      setTitle("");
      setBody("");
      setActionUrl("");
      setActionLabel("");
      await loadHistory();
    } catch (err) {
      setError((err as Error).message || "Could not send notification.");
    } finally {
      setSubmitting(false);
    }
  }

  const totalDispatched = history.reduce((acc, item) => acc + item.recipient_count, 0);
  const totalRead = history.reduce((acc, item) => acc + item.read_count, 0);
  const activeMeta = CATEGORY_OPTIONS.find((c) => c.id === category) || CATEGORY_OPTIONS[0];
  const PreviewIcon = activeMeta.Icon;

  const stats: BuiStatItem[] = [
    { label: "Broadcasts sent", value: history.length, icon: RiSendPlaneLine },
    { label: "Total deliveries", value: totalDispatched, icon: RiNotification3Line },
    {
      label: "Read acknowledgements",
      value: totalRead,
      delta: totalDispatched ? `${Math.round((totalRead / totalDispatched) * 100)}% read` : undefined,
      deltaColor: "lime",
      icon: RiCheckDoubleLine,
    },
  ];

  return (
    <main id="main-content" className="min-w-0 flex-1 bg-background-full px-4 py-6 sm:px-6 lg:px-8">
      <div className="projects-wrap flex flex-col gap-5">
        <BuiPageHeader
          title="Notifications Studio"
          subtitle="Broadcast platform updates, promotions, security alerts, or direct messages to active workspace users."
          onOpenMobileNav={outlet?.onOpenMobileNav}
        />

        {error ? (
          <div className="notice error !m-0" role="alert">
            {error}
          </div>
        ) : null}

        {notice ? (
          <div className="notice success !m-0" role="status">
            {notice}
          </div>
        ) : null}

        <BuiStatRow items={stats} />

        {/* Composer + Live Preview Grid */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <form
            onSubmit={(e) => void handleSubmit(e)}
            className="flex flex-col gap-4 rounded-xl border border-border-table bg-background-primary-default p-4 shadow-xs lg:col-span-7"
          >
            <div className="flex flex-col gap-2">
              <span className="text-body-2-semibold text-text-primary">Category</span>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {CATEGORY_OPTIONS.map((opt) => {
                  const Icon = opt.Icon;
                  const active = category === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setCategory(opt.id)}
                      className={cx(
                        "flex cursor-pointer flex-col items-start gap-1 rounded-xl border p-2.5 text-left transition-colors",
                        active
                          ? "border-accent-500 bg-accent-50/45 text-text-primary dark:bg-accent-950/25"
                          : "border-border-button-default bg-background-secondary-default/40 text-text-secondary hover:border-border-button-hover",
                      )}
                    >
                      <Icon className={cx("size-4", active ? "text-accent-500" : "text-text-tertiary")} aria-hidden />
                      <span className="text-body-2-semibold text-text-primary">{opt.label}</span>
                      <span className="text-[11px] leading-tight text-text-tertiary">{opt.desc}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="admin-notif-priority" className="text-body-2-semibold text-text-primary">
                  Priority
                </label>
                <select
                  id="admin-notif-priority"
                  value={priority}
                  onChange={(e) => setPriority(e.target.value as BroadcastPriority)}
                  className="h-9 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-body-2-medium text-text-primary outline-none focus:border-accent-500"
                >
                  <option value="low">Low</option>
                  <option value="normal">Normal</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>

              <div className="flex flex-col gap-1.5">
                <span className="text-body-2-semibold text-text-primary">Audience</span>
                <div className="grid grid-cols-2 gap-1 rounded-lg bg-background-secondary-default p-1">
                  {[
                    { id: "all" as const, label: "All active users" },
                    { id: "selected" as const, label: "Specific users" },
                  ].map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setAudience(opt.id)}
                      className={cx(
                        "h-7 cursor-pointer rounded-md border text-caption-1-semibold transition-colors",
                        audience === opt.id
                          ? "border-separator-border bg-background-primary-default text-text-primary shadow-xs"
                          : "border-transparent bg-transparent text-text-secondary",
                      )}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {audience === "selected" ? (
              <div className="flex flex-col gap-2 rounded-xl border border-separator-border bg-background-secondary-default/40 p-3">
                <div className="flex items-center gap-2 rounded-lg border border-border-button-default bg-background-primary-default px-2.5">
                  <RiSearchLine className="size-4 shrink-0 text-text-tertiary" aria-hidden />
                  <input
                    type="text"
                    value={userSearch}
                    onChange={(e) => setUserSearch(e.target.value)}
                    placeholder="Search user by @username, name, or email…"
                    className="h-9 flex-1 border-0 bg-transparent text-body-2-regular text-text-primary outline-none"
                  />
                </div>
                {searchingUsers ? (
                  <span className="text-caption-1-regular text-text-tertiary">Searching users…</span>
                ) : userResults.length > 0 ? (
                  <div className="flex max-h-40 flex-col divide-y divide-separator-border overflow-y-auto rounded-lg border border-separator-border bg-background-primary-default">
                    {userResults
                      .filter((u) => !selectedUsers.some((s) => s.id === u.id))
                      .map((u) => (
                        <button
                          key={u.id}
                          type="button"
                          onClick={() => {
                            setSelectedUsers((prev) => [...prev, u]);
                            setUserSearch("");
                            setUserResults([]);
                          }}
                          className="flex cursor-pointer items-center justify-between gap-2 border-0 bg-transparent px-3 py-2 text-left hover:bg-background-secondary-default"
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <img src={avatarUrl(u.avatar)} alt="" className="size-6 rounded-full object-cover" />
                            <span className="truncate text-body-2-medium text-text-primary">
                              {u.display_name}{" "}
                              {u.username ? <span className="text-text-tertiary">@{u.username}</span> : null}
                            </span>
                          </span>
                          <span className="truncate text-caption-1-regular text-text-tertiary">{u.email}</span>
                        </button>
                      ))}
                  </div>
                ) : null}

                {selectedUsers.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {selectedUsers.map((u) => (
                      <span
                        key={u.id}
                        className="inline-flex items-center gap-1.5 rounded-full border border-border-button-default bg-background-primary-default py-0.5 pl-1 pr-2 text-caption-1-medium text-text-primary"
                      >
                        <img src={avatarUrl(u.avatar)} alt="" className="size-4 rounded-full object-cover" />
                        <span>{u.username ? `@${u.username}` : u.display_name}</span>
                        <button
                          type="button"
                          aria-label={`Remove ${u.display_name}`}
                          onClick={() => setSelectedUsers((prev) => prev.filter((x) => x.id !== u.id))}
                          className="inline-flex size-4 cursor-pointer items-center justify-center rounded-full border-0 bg-transparent text-text-tertiary hover:text-text-primary"
                        >
                          <RiCloseLine className="size-3" aria-hidden />
                        </button>
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="flex flex-col gap-1.5">
              <label htmlFor="admin-notif-title" className="text-body-2-semibold text-text-primary">
                Title
              </label>
              <input
                id="admin-notif-title"
                type="text"
                maxLength={256}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. VERITAS v0.3 · Multi-Branch & CI Security Engines Live"
                className="h-9 rounded-lg border border-border-button-default bg-background-primary-default px-3 text-body-2-regular text-text-primary outline-none focus:border-accent-500"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="admin-notif-body" className="text-body-2-semibold text-text-primary">
                Message
              </label>
              <textarea
                id="admin-notif-body"
                rows={4}
                maxLength={4000}
                value={body}
                onChange={(e) => setBody(e.target.value)}
                placeholder="Write a clear, concise update, promotional offer, security alert, or direct message…"
                className="rounded-lg border border-border-button-default bg-background-primary-default p-3 text-body-2-regular text-text-primary outline-none focus:border-accent-500"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="admin-notif-cta-label" className="text-body-2-semibold text-text-primary">
                  Button label <span className="font-normal text-text-tertiary">(optional)</span>
                </label>
                <input
                  id="admin-notif-cta-label"
                  type="text"
                  maxLength={64}
                  value={actionLabel}
                  onChange={(e) => setActionLabel(e.target.value)}
                  placeholder="Explore Projects"
                  className="h-9 rounded-lg border border-border-button-default bg-background-primary-default px-3 text-body-2-regular text-text-primary outline-none focus:border-accent-500"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor="admin-notif-cta-url" className="text-body-2-semibold text-text-primary">
                  Target URL <span className="font-normal text-text-tertiary">(optional)</span>
                </label>
                <input
                  id="admin-notif-cta-url"
                  type="text"
                  maxLength={512}
                  value={actionUrl}
                  onChange={(e) => setActionUrl(e.target.value)}
                  placeholder="/user/projects or https://..."
                  className="h-9 rounded-lg border border-border-button-default bg-background-primary-default px-3 text-body-2-regular text-text-primary outline-none focus:border-accent-500"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-separator-border pt-3">
              <div className="flex items-center gap-2.5">
                <BuiSwitch
                  checked={sendEmail}
                  onChange={setSendEmail}
                  ariaLabel="Send email copy alongside in-app notification"
                />
                <span className="text-body-2-medium text-text-secondary">
                  Also send email copy via Resend
                </span>
              </div>

              <BuiButton type="submit" variant="primary" leadingIcon={RiSendPlaneLine} disabled={submitting}>
                {submitting ? "Sending…" : "Send notification"}
              </BuiButton>
            </div>
          </form>

          {/* Live Card Preview */}
          <div className="flex flex-col gap-3 rounded-xl border border-border-table bg-background-primary-default p-4 shadow-xs lg:col-span-5">
            <div className="flex items-center justify-between">
              <h2 className="m-0 text-body-semibold text-text-primary">User inbox preview</h2>
              <Chip variant="caption" color="neutral">
                Live preview
              </Chip>
            </div>
            <div className="rounded-xl border border-separator-border bg-accent-50/25 p-4 dark:bg-accent-950/15">
              <div className="flex items-start gap-3">
                <span className="flex size-9 shrink-0 items-center justify-center rounded-xl border border-separator-border bg-background-secondary-default">
                  <PreviewIcon className="size-4 text-accent-500" aria-hidden />
                </span>
                <div className="flex min-w-0 flex-1 flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Chip variant="caption" color={activeMeta.color}>
                      {activeMeta.label}
                    </Chip>
                    {priority !== "normal" ? (
                      <Chip
                        variant="caption"
                        color={priority === "critical" ? "rose" : priority === "high" ? "orange" : "neutral"}
                        className="uppercase"
                      >
                        {priority}
                      </Chip>
                    ) : null}
                    <span className="text-caption-1-regular text-text-tertiary">Just now</span>
                  </div>
                  <h3 className="m-0 text-body-semibold text-text-primary">
                    {title.trim() || "Notification headline appears here"}
                  </h3>
                  <p className="m-0 text-body-2-regular text-text-secondary">
                    {body.trim() || "Write a clear summary so recipients immediately see what changed or what action to take."}
                  </p>
                  {actionUrl.trim() ? (
                    <span className="mt-1 inline-flex w-fit items-center rounded-md border border-border-button-default bg-background-primary-default px-2.5 py-1 text-caption-1-semibold text-accent-500">
                      {actionLabel.trim() || "Open details"}
                    </span>
                  ) : null}
                </div>
              </div>
            </div>
            <p className="m-0 text-caption-1-regular text-text-tertiary">
              {audience === "all"
                ? "Delivered instantly over WebSocket to all active workspace users (respecting optional update/promotion preferences)."
                : `Targeting ${selectedUsers.length} selected recipient(s).`}
            </p>
          </div>
        </div>

        {/* History Table */}
        <section className="overflow-hidden rounded-xl border border-border-table bg-background-primary-default shadow-xs">
          <div className="flex items-center justify-between border-b border-separator-border bg-background-secondary-default px-4 py-3">
            <h2 className="m-0 text-body-semibold text-text-primary">Dispatch history</h2>
            <Counter>{history.length}</Counter>
          </div>
          {loading ? (
            <div className="py-8">
              <LoadingMark label="Loading history…" size="sm" />
            </div>
          ) : history.length === 0 ? (
            <p className="m-0 py-10 text-center text-body-2-regular text-text-tertiary">
              No admin broadcasts or messages dispatched yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="bui-table">
                <thead>
                  <tr>
                    <th>Category</th>
                    <th>Message</th>
                    <th>Audience</th>
                    <th className="text-right">Delivered</th>
                    <th className="text-right">Read</th>
                    <th>Sent at</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((row) => {
                    const meta =
                      CATEGORY_OPTIONS.find((c) => c.id === row.category) || CATEGORY_OPTIONS[0];
                    return (
                      <tr key={row.batch_id}>
                        <td>
                          <Chip variant="caption" color={meta.color}>
                            {meta.label}
                          </Chip>
                        </td>
                        <td>
                          <div className="flex flex-col gap-0.5">
                            <span className="text-body-2-semibold text-text-primary">{row.title}</span>
                            <span className="line-clamp-1 text-caption-1-regular text-text-secondary">
                              {row.body}
                            </span>
                          </div>
                        </td>
                        <td className="capitalize text-body-2-regular text-text-secondary">{row.audience}</td>
                        <td className="text-right tabular-nums text-body-2-medium text-text-primary">
                          {row.recipient_count}
                        </td>
                        <td className="text-right tabular-nums text-body-2-regular text-text-secondary">
                          {row.read_count} / {row.recipient_count}
                        </td>
                        <td className="text-caption-1-regular text-text-tertiary">
                          {row.created_at ? formatLocalDateTime(row.created_at) : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </main>
  );
}
