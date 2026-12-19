import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  RiCheckDoubleLine,
  RiDownloadLine,
  RiPauseLine,
  RiPlayLine,
  RiRefreshLine,
  RiShieldCheckLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  CodeViewer,
  DataTableCard,
  EmptyState,
  KpiGrid,
  PageHeader,
  PageLoader,
  SearchField,
  SelectField,
  SeverityBadge,
  SlideDrawer,
  StatusDot,
  Tabs,
  type KpiItem,
} from "@/design-system";
import { api } from "@/lib/api";
import { useDocumentTitle } from "@/lib/documentTitle";
import { relativeTime } from "@/lib/scanDisplay";
import { formatLocalDateTime } from "@/lib/time";

type AuditPerson = {
  id?: string;
  display_name?: string;
  email?: string;
  username?: string | null;
  role?: string;
};

type AuditEventItem = {
  id: string;
  actor_user_id?: string | null;
  target_user_id?: string | null;
  actor?: AuditPerson | null;
  target?: AuditPerson | null;
  action: string;
  summary: string;
  status_code?: number | null;
  severity: string;
  ip_address?: string | null;
  location_label?: string | null;
  user_agent?: string | null;
  before_state?: unknown;
  after_state?: unknown;
  payload?: unknown;
  created_at: string;
};

type AuditStatsResponse = {
  timeframe_24h: {
    total_events: number;
    http_requests: number;
    attacks_flagged: number;
    auth_failures: number;
    unique_ips: number;
  };
};

type StateLedgerRow = {
  ledger_seq: number;
  event_id: string;
  entity_type: string;
  entity_id: string;
  version_seq: number;
  prev_status?: string | null;
  next_status: string;
  reason?: string | null;
  actor_user_id?: string | null;
  record_hash: string;
  valid_from: string;
};

type ChainVerifyResult = {
  valid: boolean;
  checked_records: number;
  head_hash?: string;
  broken_at_ledger_seq?: number;
  error?: string;
};

/** Immutable system audit stream + SHA-256 tamper-evident state transition ledger. */
export function AdminAuditPage({ embedded = false }: { embedded?: boolean }) {
  if (!embedded) {
    // eslint-disable-next-line react-hooks/rules-of-hooks
    useDocumentTitle("Audit Log · VERITAS Admin");
  }

  const [tab, setTab] = useState<"events" | "ledger">("events");
  const [items, setItems] = useState<AuditEventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [stats, setStats] = useState<AuditStatsResponse | null>(null);
  const [category, setCategory] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<AuditEventItem | null>(null);

  // Immutable SHA-256 state ledger
  const [ledgerRows, setLedgerRows] = useState<StateLedgerRow[]>([]);
  const [ledgerLoading, setLedgerLoading] = useState(false);
  const [chainVerify, setChainVerify] = useState<ChainVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  const wsRef = useRef<WebSocket | null>(null);

  const loadEvents = useCallback(async (targetPage = page) => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ page: String(targetPage), page_size: "40" });
      if (category) params.set("category", category);
      if (severityFilter) params.set("severity", severityFilter);
      if (actionFilter.trim()) params.set("action", actionFilter.trim());
      const [evRes, stRes] = await Promise.all([
        api<{ items: AuditEventItem[]; total: number }>(`/admin/audit-events?${params.toString()}`),
        api<AuditStatsResponse>("/admin/audit-stats").catch(() => null),
      ]);
      setItems(evRes.items || []);
      setTotal(evRes.total || 0);
      if (stRes) setStats(stRes);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Could not load audit stream.");
    } finally {
      setLoading(false);
    }
  }, [page, category, severityFilter, actionFilter]);

  const loadLedger = useCallback(async () => {
    setLedgerLoading(true);
    try {
      const res = await api<{ items: StateLedgerRow[] }>("/admin/state-history?page=1&page_size=50");
      setLedgerRows(res.items || []);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLedgerLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  useEffect(() => {
    if (tab === "ledger") void loadLedger();
  }, [tab, loadLedger]);

  useEffect(() => {
    if (!autoRefresh) {
      wsRef.current?.close();
      wsRef.current = null;
      return;
    }
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${protocol}//${window.location.host}/admin/audit-events/ws`);
    wsRef.current = ws;
    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data) as { type?: string; event?: AuditEventItem };
        if (parsed.type === "audit_event" && parsed.event && page === 1 && !category && !severityFilter && !actionFilter) {
          setItems((prev) => [parsed.event!, ...prev.filter((x) => x.id !== parsed.event!.id)].slice(0, 40));
          setTotal((t) => t + 1);
        }
      } catch {
        /* ignore heartbeat */
      }
    };
    return () => {
      ws.close();
    };
  }, [autoRefresh, page, category, severityFilter, actionFilter]);

  async function verifyChain() {
    setVerifying(true);
    try {
      const res = await api<ChainVerifyResult>("/admin/state-history/verify-chain");
      setChainVerify(res);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setVerifying(false);
    }
  }

  function exportJson() {
    const blob = new Blob([JSON.stringify(items, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "veritas-audit-events.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  const tf = stats?.timeframe_24h;
  const kpis: KpiItem[] = [
    { label: "Audit Events (24h)", value: tf?.total_events ?? total, icon: RiShieldCheckLine },
    { label: "HTTP Requests (24h)", value: tf?.http_requests ?? 0, icon: RiRefreshLine },
    {
      label: "Attacks Flagged (24h)",
      value: tf?.attacks_flagged ?? 0,
      icon: RiShieldCheckLine,
      deltaTone: (tf?.attacks_flagged ?? 0) > 0 ? "critical" : "success",
    },
    {
      label: "Unique IPs (24h)",
      value: tf?.unique_ips ?? 0,
      icon: RiCheckDoubleLine,
      subtitle: `${tf?.auth_failures ?? 0} auth failures`,
    },
  ];

  const totalPages = Math.max(1, Math.ceil(total / 40));
  const Wrapper = embedded ? "div" : "main";
  const wrapperCls = embedded
    ? "flex flex-col gap-5"
    : "mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8";

  return (
    <Wrapper className={wrapperCls}>
      {!embedded ? (
        <PageHeader
          title="Audit Log & Tamper-Evident Ledger"
          subtitle="Real-time WebSocket forensics feed paired with SHA-256 hash-chained state transitions."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="secondary"
                leadingIcon={autoRefresh ? RiPauseLine : RiPlayLine}
                onClick={() => setAutoRefresh((v) => !v)}
              >
                {autoRefresh ? "Pause stream" : "Resume stream"}
              </Button>
              <Button type="button" variant="secondary" leadingIcon={RiDownloadLine} disabled={!items.length} onClick={exportJson}>
                Export JSON
              </Button>
              <Button type="button" variant="primary" leadingIcon={RiRefreshLine} loading={loading} onClick={() => void loadEvents()}>
                Refresh
              </Button>
            </div>
          }
        />
      ) : null}

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <KpiGrid items={kpis} />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          size="sm"
          ariaLabel="Audit views"
          value={tab}
          onChange={setTab}
          items={[
            { id: "events", label: "Event Stream", count: total },
            { id: "ledger", label: "SHA-256 State Ledger" },
          ]}
        />
        {tab === "events" ? (
          <div className="flex flex-wrap items-center gap-2">
            <StatusDot tone={autoRefresh ? "green" : "neutral"} pulse={autoRefresh} label={autoRefresh ? "Live WS" : "Paused"} />
            <SelectField
              aria-label="Category"
              value={category}
              onChange={(e) => {
                setCategory(e.target.value);
                setPage(1);
              }}
              className="h-9 text-[12.5px]"
            >
              <option value="">All categories</option>
              <option value="attacks">Attack signals</option>
              <option value="auth_failures">Auth failures</option>
              <option value="admin">Admin actions</option>
              <option value="github">GitHub OAuth</option>
              <option value="api">API telemetry</option>
            </SelectField>
            <SelectField
              aria-label="Severity"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(1);
              }}
              className="h-9 text-[12.5px]"
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </SelectField>
            <SearchField
              value={actionFilter}
              onChange={(v) => {
                setActionFilter(v);
                setPage(1);
              }}
              placeholder="Filter action…"
              className="w-48"
            />
          </div>
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="primary"
              size="sm"
              leadingIcon={RiShieldCheckLine}
              loading={verifying}
              onClick={() => void verifyChain()}
            >
              Verify SHA-256 Chain
            </Button>
            <a
              href="/admin/state-history/export.csv"
              className="ss-btn ss-btn--secondary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
            >
              <RiDownloadLine className="size-3.5" aria-hidden="true" />
              Export CSV
            </a>
          </div>
        )}
      </div>

      {tab === "ledger" && chainVerify ? (
        <AlertBanner tone={chainVerify.valid ? "success" : "error"} title={chainVerify.valid ? "SHA-256 Hash Chain Verified Intact" : "Chain Verification Alert"}>
          {chainVerify.valid
            ? `Validated ${chainVerify.checked_records} immutable records · Head hash: ${chainVerify.head_hash?.slice(0, 16)}…`
            : `Mismatch at ledger sequence #${chainVerify.broken_at_ledger_seq}: ${chainVerify.error}`}
        </AlertBanner>
      ) : null}

      {tab === "events" ? (
        <DataTableCard
          kicker="Telemetry"
          title={`${total} matching events`}
          footer={
            totalPages > 1 ? (
              <>
                <span className="text-[12px] text-[var(--text-muted)]">
                  Page {page} of {totalPages}
                </span>
                <div className="flex gap-1.5">
                  <Button type="button" size="xs" variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                    Previous
                  </Button>
                  <Button type="button" size="xs" variant="secondary" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                    Next
                  </Button>
                </div>
              </>
            ) : undefined
          }
        >
          {loading ? (
            <PageLoader label="Loading audit log…" />
          ) : items.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No audit events match" description="Adjust category, severity, or action filters." />
            </div>
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Action / Summary</th>
                  <th>Actor</th>
                  <th className="hidden md:table-cell">Origin IP</th>
                  <th className="text-right">When</th>
                </tr>
              </thead>
              <tbody>
                {items.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelected(ev)}
                    className="cursor-pointer transition-colors hover:bg-[var(--bg-subtle)]/65"
                  >
                    <td>
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td>
                      <Badge size="sm" tone="neutral" mono>{ev.action}</Badge>
                      <span className="mt-0.5 block text-[12.5px] text-[var(--text-secondary)]">
                        {ev.summary}
                      </span>
                    </td>
                    <td className="text-[12.5px]">
                      {ev.actor?.display_name || ev.actor?.email || ev.actor_user_id?.slice(0, 8) || "system"}
                    </td>
                    <td className="hidden md:table-cell font-mono text-[12px] text-[var(--text-muted)]">
                      {ev.ip_address || "—"}
                    </td>
                    <td className="text-right font-mono text-[11.5px] text-[var(--text-muted)]">
                      {relativeTime(ev.created_at) || formatLocalDateTime(ev.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </DataTableCard>
      ) : (
        <DataTableCard kicker="Immutable Ledger" title={`${ledgerRows.length} recent transitions`}>
          {ledgerLoading ? (
            <PageLoader label="Reading immutable state ledger…" />
          ) : (
            <table className="v-table">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Entity</th>
                  <th>Transition</th>
                  <th>Record SHA-256</th>
                  <th className="text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {ledgerRows.map((row) => (
                  <tr key={row.ledger_seq}>
                    <td className="font-mono font-bold">#{row.ledger_seq}</td>
                    <td>
                      <Badge size="sm" tone="ai" className="capitalize">{row.entity_type}</Badge>
                      <span className="ml-1.5 font-mono text-[11.5px] text-[var(--text-muted)]">
                        {row.entity_id.slice(0, 10)} (v{row.version_seq})
                      </span>
                    </td>
                    <td className="font-mono text-[12px]">
                      <span className="text-[var(--text-muted)]">{row.prev_status || "genesis"}</span>
                      <span className="mx-1.5">→</span>
                      <strong className="text-[var(--text-primary)]">{row.next_status}</strong>
                    </td>
                    <td className="font-mono text-[11.5px] text-[var(--text-muted)]">
                      {row.record_hash.slice(0, 18)}…
                    </td>
                    <td className="text-right text-[12px] text-[var(--text-muted)]">
                      {formatLocalDateTime(row.valid_from)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </DataTableCard>
      )}

      {/* Event Forensic Inspector */}
      <SlideDrawer
        open={Boolean(selected)}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        title={selected ? selected.action : "Audit event"}
        subtitle={selected ? formatLocalDateTime(selected.created_at) : undefined}
      >
        {selected ? (
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selected.severity} />
              {selected.status_code ? <Badge mono tone="neutral">HTTP {selected.status_code}</Badge> : null}
              {selected.location_label ? <Badge tone="low">{selected.location_label}</Badge> : null}
            </div>

            <div className="grid grid-cols-1 gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 p-3.5 sm:grid-cols-2">
              <div>
                <span className="block text-[11px] font-bold text-[var(--text-muted)] uppercase">Actor</span>
                {selected.actor_user_id ? (
                  <Link to={`/admin/directory/${selected.actor_user_id}`} className="text-[13px] font-semibold text-[var(--text-accent)] no-underline hover:underline">
                    {selected.actor?.display_name || selected.actor_user_id}
                  </Link>
                ) : (
                  <span className="text-[13px]">System</span>
                )}
              </div>
              <div>
                <span className="block text-[11px] font-bold text-[var(--text-muted)] uppercase">Target</span>
                {selected.target_user_id ? (
                  <Link to={`/admin/directory/${selected.target_user_id}`} className="text-[13px] font-semibold text-[var(--text-accent)] no-underline hover:underline">
                    {selected.target?.display_name || selected.target_user_id}
                  </Link>
                ) : (
                  <span className="text-[13px] text-[var(--text-muted)]">—</span>
                )}
              </div>
              <div>
                <span className="block text-[11px] font-bold text-[var(--text-muted)] uppercase">IP Address</span>
                <span className="font-mono text-[12.5px]">{selected.ip_address || "—"}</span>
              </div>
              <div>
                <span className="block text-[11px] font-bold text-[var(--text-muted)] uppercase">User Agent</span>
                <span className="block truncate text-[12px] text-[var(--text-secondary)]">
                  {selected.user_agent || "—"}
                </span>
              </div>
            </div>

            <CodeViewer
              code={JSON.stringify(
                {
                  summary: selected.summary,
                  before_state: selected.before_state,
                  after_state: selected.after_state,
                  payload: selected.payload,
                },
                null,
                2,
              )}
              title="Forensic Context & State Diff"
            />
          </div>
        ) : null}
      </SlideDrawer>
    </Wrapper>
  );
}
