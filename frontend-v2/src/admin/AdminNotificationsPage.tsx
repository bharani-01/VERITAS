import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  RiAlarmWarningLine,
  RiChat3Line,
  RiCheckDoubleLine,
  RiCloseLine,
  RiGiftLine,
  RiMegaphoneLine,
  RiNotification3Line,
  RiSendPlaneLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  Checkbox,
  DataTableCard,
  EmptyState,
  KpiGrid,
  PageHeader,
  Panel,
  SelectField,
  TextArea,
  TextField,
  useToast,
  type BadgeTone,
  type KpiItem,
} from "@/design-system";
import { api, type User } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { formatLocalDateTime } from "@/lib/time";
import { cx } from "@/utils/cx";

type CategoryOption = "update" | "promotion" | "alert" | "message";
type AudienceOption = "all_active" | "admins" | "selected";

type BroadcastHistoryItem = {
  batch_id: string;
  title: string;
  body: string;
  category: CategoryOption;
  priority: string;
  audience: string;
  recipient_count: number;
  read_count: number;
  created_at?: string | null;
};

const CATEGORY_OPTIONS: Array<{
  id: CategoryOption;
  label: string;
  desc: string;
  tone: BadgeTone;
  Icon: typeof RiMegaphoneLine;
}> = [
  { id: "update", label: "Platform Update", desc: "Release & engine updates", tone: "low", Icon: RiMegaphoneLine },
  { id: "promotion", label: "Promotion", desc: "Feature highlights & events", tone: "ai", Icon: RiGiftLine },
  { id: "alert", label: "Security Alert", desc: "Urgent operational notices", tone: "critical", Icon: RiAlarmWarningLine },
  { id: "message", label: "Direct Message", desc: "Targeted user message", tone: "success", Icon: RiChat3Line },
];

/** Admin Notifications Broadcast Studio with live card preview and dispatch history. */
export function AdminNotificationsPage() {
  useDocumentTitle("Broadcasts Studio · VERITAS Admin");
  const { push } = useToast();

  const [category, setCategory] = useState<CategoryOption>("update");
  const [priority, setPriority] = useState<"normal" | "high" | "urgent">("normal");
  const [audience, setAudience] = useState<AudienceOption>("all_active");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [actionUrl, setActionUrl] = useState("");
  const [actionLabel, setActionLabel] = useState("");
  const [sendEmail, setSendEmail] = useState(false);

  const [userSearch, setUserSearch] = useState("");
  const [userResults, setUserResults] = useState<User[]>([]);
  const [selectedUsers, setSelectedUsers] = useState<User[]>([]);

  const [history, setHistory] = useState<BroadcastHistoryItem[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    try {
      const res = await api<{ items: BroadcastHistoryItem[] }>("/admin/notifications/history?limit=40");
      setHistory(res.items || []);
    } catch {
      /* handled softly */
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    if (audience !== "selected" || !userSearch.trim()) {
      setUserResults([]);
      return;
    }
    const timer = window.setTimeout(() => {
      api<{ items: User[] }>(
        `/admin/users?q=${encodeURIComponent(userSearch.trim())}&account_status=active&page_size=8`,
      )
        .then((res) => setUserResults(res.items || []))
        .catch(() => setUserResults([]));
    }, 180);
    return () => window.clearTimeout(timer);
  }, [audience, userSearch]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!title.trim() || !body.trim()) {
      setError("Title and message body are required.");
      return;
    }
    if (audience === "selected" && !selectedUsers.length) {
      setError("Select at least one active user recipient.");
      return;
    }
    setSubmitting(true);
    setError(null);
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
      push(
        `Delivered to ${res.delivered_count} user(s)${res.email_queued_count ? ` · ${res.email_queued_count} emails queued` : ""}`,
        "success",
      );
      setTitle("");
      setBody("");
      setActionUrl("");
      setActionLabel("");
      await loadHistory();
    } catch (err) {
      setError((err as Error).message || "Could not dispatch broadcast.");
    } finally {
      setSubmitting(false);
    }
  }

  const totalDispatched = history.reduce((acc, item) => acc + item.recipient_count, 0);
  const totalRead = history.reduce((acc, item) => acc + item.read_count, 0);
  const activeMeta = CATEGORY_OPTIONS.find((c) => c.id === category) || CATEGORY_OPTIONS[0];
  const PreviewIcon = activeMeta.Icon;

  const stats: KpiItem[] = [
    { label: "Broadcasts Sent", value: history.length, icon: RiSendPlaneLine },
    { label: "Total Deliveries", value: totalDispatched, icon: RiNotification3Line },
    {
      label: "Read Acknowledgements",
      value: totalRead,
      delta: totalDispatched ? `${Math.round((totalRead / totalDispatched) * 100)}% read` : undefined,
      deltaTone: "success",
      icon: RiCheckDoubleLine,
    },
  ];

  return (
    <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title="Notifications Broadcast Studio"
        subtitle="Dispatch platform advisories, product release notes, promotions, and direct messages."
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <KpiGrid items={stats} className="lg:grid-cols-3" />

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Panel className="lg:col-span-7">
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">Category</span>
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
                        "flex cursor-pointer flex-col items-start gap-1 rounded-[8px] border p-2.5 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                        active
                          ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)]"
                          : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--border-control)]",
                      )}
                    >
                      <Icon
                        className={cx("size-4", active ? "text-[var(--text-accent)]" : "text-[var(--text-muted)]")}
                        aria-hidden="true"
                      />
                      <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">{opt.label}</span>
                      <span className="text-[11px] leading-tight text-[var(--text-muted)]">{opt.desc}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <SelectField
                label="Audience"
                value={audience}
                onChange={(e) => setAudience(e.target.value as AudienceOption)}
              >
                <option value="all_active">All Active Users</option>
                <option value="admins">Administrators Only</option>
                <option value="selected">Selected Users</option>
              </SelectField>

              <SelectField
                label="Priority"
                value={priority}
                onChange={(e) => setPriority(e.target.value as typeof priority)}
              >
                <option value="normal">Normal</option>
                <option value="high">High</option>
                <option value="urgent">Urgent</option>
              </SelectField>
            </div>

            {audience === "selected" ? (
              <div className="flex flex-col gap-2 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 p-3">
                <TextField
                  label="Add recipients"
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                  placeholder="Search active users by name or email…"
                />
                {userResults.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {userResults.map((u) => {
                      const already = selectedUsers.some((s) => s.id === u.id);
                      return (
                        <Button
                          key={u.id}
                          type="button"
                          size="xs"
                          variant={already ? "primary" : "secondary"}
                          onClick={() => {
                            if (already) return;
                            setSelectedUsers((prev) => [...prev, u]);
                            setUserSearch("");
                          }}
                        >
                          <img src={avatarUrl(u.avatar || "slate")} alt="" className="size-4 rounded-full" />
                          <span>{u.display_name}</span>
                        </Button>
                      );
                    })}
                  </div>
                ) : null}
                {selectedUsers.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {selectedUsers.map((u) => (
                      <button
                        key={u.id}
                        type="button"
                        onClick={() => setSelectedUsers((prev) => prev.filter((x) => x.id !== u.id))}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-[5px] border border-[var(--border-control)] bg-[var(--bg-surface)] px-2 py-0.5 text-[12px] font-medium"
                      >
                        <span>{u.display_name}</span>
                        <RiCloseLine className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
                      </button>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}

            <TextField
              label="Headline"
              required
              maxLength={140}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Scheduled Semgrep rule pack upgrade"
            />

            <TextArea
              label="Message body"
              required
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder="Provide concise context, affected systems, or recommended next steps…"
            />

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <TextField
                label="Action route / URL (optional)"
                mono
                value={actionUrl}
                onChange={(e) => setActionUrl(e.target.value)}
                placeholder="/user/projects"
              />
              <TextField
                label="Action button label (optional)"
                value={actionLabel}
                onChange={(e) => setActionLabel(e.target.value)}
                placeholder="Open projects"
              />
            </div>

            <Checkbox
              checked={sendEmail}
              onChange={setSendEmail}
              label="Also dispatch email copy to eligible recipients"
              description="Respects each user's opt-in notification preferences for updates & promotions."
            />

            <div className="flex justify-end border-t border-[var(--border-subtle)] pt-3">
              <Button type="submit" variant="primary" leadingIcon={RiSendPlaneLine} loading={submitting}>
                Send broadcast
              </Button>
            </div>
          </form>
        </Panel>

        {/* Live Inbox Card Preview */}
        <Panel calibrated className="flex flex-col gap-3 lg:col-span-5">
          <div>
            <h2 className="m-0 text-[14.5px] font-semibold text-[var(--text-primary)]">
              Live User Inbox Preview
            </h2>
            <p className="m-0 text-[12px] text-[var(--text-muted)]">
              Preview how the announcement renders in recipient Notification Centers.
            </p>
          </div>

          <div className="rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-canvas)] p-4">
            <div className="flex items-start gap-3">
              <span className="flex size-9 shrink-0 items-center justify-center rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-accent)]">
                <PreviewIcon className="size-4" aria-hidden="true" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge size="sm" tone={activeMeta.tone}>{activeMeta.label}</Badge>
                  {priority !== "normal" ? (
                    <Badge size="sm" tone={priority === "urgent" ? "critical" : "high"} className="uppercase">
                      {priority}
                    </Badge>
                  ) : null}
                  <span className="text-[11px] text-[var(--text-muted)]">Just now</span>
                </div>
                <h3 className="m-0 mt-1.5 text-[14px] font-semibold text-[var(--text-primary)]">
                  {title.trim() || "Broadcast title preview"}
                </h3>
                <p className="m-0 mt-1 text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
                  {body.trim() || "Your message body will appear here in crisp high-contrast typography."}
                </p>
                {actionUrl.trim() ? (
                  <span className="ss-btn ss-btn--secondary ss-btn--xs mt-2.5 inline-flex">
                    {actionLabel.trim() || "Open"}
                  </span>
                ) : null}
              </div>
            </div>
          </div>
        </Panel>
      </div>

      <DataTableCard kicker="Dispatch Log" title={`${history.length} recent broadcasts`}>
        {history.length === 0 ? (
          <div className="p-4">
            <EmptyState icon={RiNotification3Line} title="No broadcasts yet" description="Sent administrator announcements appear here." />
          </div>
        ) : (
          <table className="v-table">
            <thead>
              <tr>
                <th>Headline</th>
                <th>Category</th>
                <th>Audience</th>
                <th>Read Rate</th>
                <th className="text-right">Sent</th>
              </tr>
            </thead>
            <tbody>
              {history.map((h) => {
                const pct = h.recipient_count ? Math.round((h.read_count / h.recipient_count) * 100) : 0;
                return (
                  <tr key={h.batch_id}>
                    <td>
                      <strong className="block text-[13.5px] text-[var(--text-primary)]">{h.title}</strong>
                      <span className="line-clamp-1 text-[12px] text-[var(--text-muted)]">{h.body}</span>
                    </td>
                    <td>
                      <Badge size="sm" tone={CATEGORY_OPTIONS.find((c) => c.id === h.category)?.tone ?? "neutral"} className="capitalize">
                        {h.category}
                      </Badge>
                    </td>
                    <td className="capitalize text-[12.5px]">{h.audience.replace(/_/g, " ")}</td>
                    <td className="font-mono text-[12.5px] tabular-nums">
                      {h.read_count}/{h.recipient_count} ({pct}%)
                    </td>
                    <td className="text-right text-[12px] text-[var(--text-muted)]">
                      {h.created_at ? formatLocalDateTime(h.created_at) : "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </DataTableCard>
    </main>
  );
}
