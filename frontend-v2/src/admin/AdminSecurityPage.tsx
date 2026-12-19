import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import {
  RiAddLine,
  RiAlarmWarningLine,
  RiCheckLine,
  RiLock2Line,
  RiRadarLine,
  RiRefreshLine,
  RiShieldCheckLine,
  RiSparklingLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  ChartFrame,
  ConfirmButton,
  DataTableCard,
  EmptyState,
  KpiGrid,
  PageHeader,
  PageLoader,
  Panel,
  SeverityBadge,
  StackedSeverityBarChart,
  StatusDot,
  Tabs,
  TextField,
  TrendAreaChart,
  useToast,
  type KpiItem,
} from "@/design-system";
import { api } from "@/lib/api";
import { useDocumentTitle } from "@/lib/documentTitle";
import { formatLocalDateTime } from "@/lib/time";
import type { BlockedIpEntry } from "@/lib/workspace";
import { AdminAuditPage } from "./AdminAuditPage";

type HttpItem = {
  id: string;
  method: string;
  path: string;
  status_code: number;
  duration_ms: number;
  ip_address: string | null;
  classification: string;
  severity: string;
  signals: string[];
  created_at: string;
};

type Overview = {
  status: "safe" | "warning" | "critical";
  reason: string;
  window_minutes: number;
  totals_15m: {
    requests: number;
    suspicious: number;
    by_severity: Record<string, number>;
    by_classification: Record<string, number>;
  };
  volume_60m: Array<{ t: string; count: number }>;
  recent_suspicious: HttpItem[];
};

type AiAnalyze = {
  status: string;
  summary: string;
  suggestions: Array<{ title: string; family: string; priority: string; steps: string[] }>;
};

type RateLimitResponse = {
  enabled: boolean;
  total_throttled: number;
  active_buckets: number;
  rules: Array<{ key?: string; limit?: number; window_seconds?: number }>;
};

type ThreatIntelStatus = {
  kev_count?: number;
  epss_count?: number;
  last_synced_at?: string | null;
};

/** Security Operations, IPS Firewall Quarantine, Threat Intel & Live Audit Feed. */
export function AdminSecurityPage() {
  useDocumentTitle("Security & IPS · VERITAS Admin");
  const { push } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const initialTab = searchParams.get("tab") === "events" ? "events" : searchParams.get("tab") === "ips" ? "ips" : "overview";
  const [activeTab, setActiveTab] = useState<"overview" | "ips" | "events">(initialTab);

  const [overview, setOverview] = useState<Overview | null>(null);
  const [blockedIps, setBlockedIps] = useState<BlockedIpEntry[]>([]);
  const [rateLimits, setRateLimits] = useState<RateLimitResponse | null>(null);
  const [intelStatus, setIntelStatus] = useState<ThreatIntelStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Groq HTTP security analyzer
  const [aiAnalyze, setAiAnalyze] = useState<AiAnalyze | null>(null);
  const [analyzing, setAnalyzing] = useState(false);

  // Threat intel sync
  const [syncingIntel, setSyncingIntel] = useState(false);

  // Manual IPS block form
  const [blockIpInput, setBlockIpInput] = useState("");
  const [blockReason, setBlockReason] = useState("");
  const [blockMinutes, setBlockMinutes] = useState(60);
  const [ipsBusy, setIpsBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [ov, ips, rl, intel] = await Promise.all([
        api<Overview>("/admin/security-overview"),
        api<{ items: BlockedIpEntry[] }>("/admin/security/blocked-ips"),
        api<RateLimitResponse>("/admin/rate-limits").catch(() => null),
        api<ThreatIntelStatus>("/admin/threat-intel/status").catch(() => null),
      ]);
      setOverview(ov);
      setBlockedIps(ips.items || []);
      if (rl) setRateLimits(rl);
      if (intel) setIntelStatus(intel);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Could not load security telemetry.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  function changeTab(next: "overview" | "ips" | "events") {
    setActiveTab(next);
    const params = new URLSearchParams(searchParams);
    if (next === "overview") params.delete("tab");
    else params.set("tab", next);
    setSearchParams(params, { replace: true });
  }

  async function runAiAnalyze() {
    setAnalyzing(true);
    try {
      const res = await api<AiAnalyze>("/admin/security-analyze", { method: "POST" });
      setAiAnalyze(res);
      push("AI security analysis completed", "success");
    } catch (err) {
      push((err as Error).message || "Analysis failed", "error");
    } finally {
      setAnalyzing(false);
    }
  }

  async function syncThreatIntel() {
    setSyncingIntel(true);
    try {
      await api("/admin/threat-intel/sync", { method: "POST" });
      push("Threat intel feeds synchronized", "success");
      await load();
    } catch (err) {
      push((err as Error).message || "Threat intel sync failed", "error");
    } finally {
      setSyncingIntel(false);
    }
  }

  async function handleBlockIp(ip: string, reason?: string, mins = 60) {
    setIpsBusy(true);
    try {
      await api("/admin/security/blocked-ips", {
        method: "POST",
        body: JSON.stringify({
          ip_address: ip.trim(),
          reason: reason?.trim() || "Manually quarantined by administrator",
          expires_in_minutes: mins,
        }),
      });
      push(`Quarantined IP ${ip}`, "info");
      setBlockIpInput("");
      setBlockReason("");
      await load();
    } catch (err) {
      push((err as Error).message || "Could not block IP", "error");
    } finally {
      setIpsBusy(false);
    }
  }

  async function handleUnblockIp(ip: string) {
    setIpsBusy(true);
    try {
      await api(`/admin/security/blocked-ips/${encodeURIComponent(ip)}`, { method: "DELETE" });
      push(`Unblocked IP ${ip}`, "success");
      await load();
    } catch (err) {
      push((err as Error).message || "Could not unblock IP", "error");
    } finally {
      setIpsBusy(false);
    }
  }

  async function handleManualBlockSubmit(e: FormEvent) {
    e.preventDefault();
    if (!blockIpInput.trim()) return;
    await handleBlockIp(blockIpInput, blockReason, blockMinutes);
  }

  if (loading && !overview) {
    return <PageLoader label="Loading real-time defense telemetry…" />;
  }

  const statusTone = overview?.status === "critical" ? "rose" : overview?.status === "warning" ? "yellow" : "green";

  const kpis: KpiItem[] = [
    {
      label: "Defense Posture",
      value: overview?.status.toUpperCase() || "SAFE",
      icon: RiShieldCheckLine,
      delta: overview?.reason || "Nominal",
      deltaTone: overview?.status === "critical" ? "critical" : overview?.status === "warning" ? "high" : "success",
    },
    {
      label: "Requests (15m)",
      value: overview?.totals_15m.requests ?? 0,
      icon: RiRadarLine,
      subtitle: `${overview?.totals_15m.suspicious ?? 0} suspicious patterns`,
    },
    {
      label: "Active IPS Quarantines",
      value: blockedIps.filter((b) => b.active).length,
      icon: RiLock2Line,
      delta: `${rateLimits?.total_throttled ?? 0} throttled`,
      deltaTone: blockedIps.some((b) => b.active) ? "critical" : "neutral",
    },
    {
      label: "Threat Intel Records",
      value: (intelStatus?.kev_count ?? 0) + (intelStatus?.epss_count ?? 0),
      icon: RiAlarmWarningLine,
      delta: `${intelStatus?.kev_count ?? 0} KEV`,
      deltaTone: "ai",
    },
  ];

  const classEntries = Object.entries(overview?.totals_15m.by_classification || {}).filter(
    ([key, count]) => key !== "clean" && count > 0,
  );

  return (
    <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2.5">
            <span>Security Operations &amp; Active IPS</span>
            <StatusDot tone={statusTone} pulse label={overview?.status.toUpperCase() || "SAFE"} />
          </span>
        }
        subtitle={overview?.reason || "Live HTTP anomaly classification, active firewall quarantines, and CISA KEV sync."}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              leadingIcon={RiRefreshLine}
              loading={syncingIntel}
              onClick={() => void syncThreatIntel()}
            >
              Sync Threat Intel
            </Button>
            <Button
              type="button"
              variant="primary"
              leadingIcon={RiSparklingLine}
              loading={analyzing}
              onClick={() => void runAiAnalyze()}
            >
              AI Traffic Analyzer
            </Button>
          </div>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <KpiGrid items={kpis} />

      <Tabs
        ariaLabel="Security workspace views"
        value={activeTab}
        onChange={changeTab}
        items={[
          { id: "overview", label: "Threat Telemetry" },
          { id: "ips", label: "IPS Quarantine Blocklist", count: blockedIps.filter((b) => b.active).length },
          { id: "events", label: "Live Audit Stream" },
        ]}
      />

      {aiAnalyze ? (
        <Panel calibrated>
          <div className="mb-2 flex items-center justify-between">
            <Badge tone="ai">Groq Security Agent</Badge>
            <Badge tone="neutral">{aiAnalyze.status}</Badge>
          </div>
          <p className="m-0 text-[13.5px] leading-relaxed text-[var(--text-primary)]">{aiAnalyze.summary}</p>
          {aiAnalyze.suggestions?.length ? (
            <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
              {aiAnalyze.suggestions.map((sug, i) => (
                <div key={i} className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
                  <div className="flex items-center justify-between gap-2">
                    <strong className="text-[13px] text-[var(--text-primary)]">{sug.title}</strong>
                    <Badge size="sm" tone={sug.priority === "high" ? "critical" : "medium"}>{sug.priority}</Badge>
                  </div>
                  <ul className="mt-1.5 mb-0 pl-4 text-[12px] text-[var(--text-secondary)]">
                    {sug.steps.map((st, j) => <li key={j}>{st}</li>)}
                  </ul>
                </div>
              ))}
            </div>
          ) : null}
        </Panel>
      ) : null}

      {activeTab === "overview" ? (
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <ChartFrame
              calibrated
              title="60-Minute HTTP Request Telemetry"
              subtitle="Per-minute request rate hitting backend services."
              headline={overview?.totals_15m.requests ?? 0}
              className="xl:col-span-7"
            >
              <TrendAreaChart
                categories={(overview?.volume_60m || []).map((b) => b.t.slice(11, 16) || b.t)}
                height={220}
                mode="area"
                series={[{ name: "HTTP requests", data: (overview?.volume_60m || []).map((b) => b.count) }]}
              />
            </ChartFrame>

            <ChartFrame
              calibrated
              title="Flagged Signal Breakdown (15m)"
              subtitle="Classification hits across SQLi, XSS, LFI, SSRF & anomaly probes."
              headline={overview?.totals_15m.suspicious ?? 0}
              className="xl:col-span-5"
            >
              <StackedSeverityBarChart
                height={220}
                distributed
                stacked={false}
                categories={classEntries.map(([k]) => k)}
                series={[{ name: "Hits", data: classEntries.map(([, v]) => v) }]}
                emptyLabel="Zero suspicious patterns detected in the last 15 minutes."
              />
            </ChartFrame>
          </div>

          <DataTableCard kicker="Suspicious Signals" title={`${overview?.recent_suspicious.length ?? 0} recent anomalous HTTP calls`}>
            {!overview?.recent_suspicious.length ? (
              <div className="p-4">
                <EmptyState icon={RiCheckLine} title="No suspicious traffic detected" description="All monitored HTTP requests over the last 15 minutes passed baseline checks." />
              </div>
            ) : (
              <table className="v-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Classification</th>
                    <th>Method &amp; Path</th>
                    <th>Origin IP</th>
                    <th className="text-right">Quarantine</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.recent_suspicious.map((item) => (
                    <tr key={item.id}>
                      <td><SeverityBadge severity={item.severity} /></td>
                      <td><Badge size="sm" tone="critical" mono>{item.classification}</Badge></td>
                      <td className="font-mono text-[12px]">
                        <strong>{item.method}</strong> {item.path}
                      </td>
                      <td className="font-mono text-[12px] text-[var(--text-muted)]">
                        {item.ip_address || "—"}
                      </td>
                      <td className="text-right">
                        {item.ip_address ? (
                          <ConfirmButton
                            size="xs"
                            variant="danger"
                            confirmLabel={`Block ${item.ip_address}?`}
                            disabled={ipsBusy}
                            onConfirm={() =>
                              void handleBlockIp(item.ip_address!, `Blocked after ${item.classification} signal`)
                            }
                          >
                            Quarantine IP
                          </ConfirmButton>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </DataTableCard>
        </div>
      ) : activeTab === "ips" ? (
        <div className="flex flex-col gap-4">
          <Panel>
            <h2 className="m-0 mb-3 text-[14.5px] font-semibold text-[var(--text-primary)]">
              Add Manual IPS Firewall Rule
            </h2>
            <form onSubmit={handleManualBlockSubmit} className="grid grid-cols-1 gap-3 sm:grid-cols-12 sm:items-end">
              <div className="sm:col-span-3">
                <TextField
                  label="IP Address"
                  mono
                  required
                  value={blockIpInput}
                  onChange={(e) => setBlockIpInput(e.target.value)}
                  placeholder="203.0.113.42"
                />
              </div>
              <div className="sm:col-span-5">
                <TextField
                  label="Reason"
                  value={blockReason}
                  onChange={(e) => setBlockReason(e.target.value)}
                  placeholder="Automated scanner / credential stuffing"
                />
              </div>
              <div className="sm:col-span-2">
                <TextField
                  label="Minutes"
                  type="number"
                  min={1}
                  max={525600}
                  value={blockMinutes}
                  onChange={(e) => setBlockMinutes(Number(e.target.value))}
                />
              </div>
              <div className="sm:col-span-2">
                <Button type="submit" variant="danger" className="w-full" leadingIcon={RiAddLine} loading={ipsBusy}>
                  Quarantine
                </Button>
              </div>
            </form>
          </Panel>

          <DataTableCard kicker="IPS Firewall" title={`${blockedIps.length} quarantined IP rules`}>
            {!blockedIps.length ? (
              <div className="p-4">
                <EmptyState icon={RiShieldCheckLine} title="No IP addresses quarantined" description="Blocked client IPs will appear here for expiration or manual unblock." />
              </div>
            ) : (
              <table className="v-table">
                <thead>
                  <tr>
                    <th>IP Address</th>
                    <th>Status</th>
                    <th>Category</th>
                    <th>Hits</th>
                    <th>Expires</th>
                    <th>Reason</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {blockedIps.map((b) => (
                    <tr key={b.ip_address}>
                      <td className="font-mono font-bold text-[var(--text-primary)]">{b.ip_address}</td>
                      <td>
                        <Badge size="sm" tone={b.active ? "critical" : "neutral"}>
                          {b.active ? "BLOCKED" : "EXPIRED"}
                        </Badge>
                      </td>
                      <td><Badge size="sm" tone="high" mono>{b.attack_category}</Badge></td>
                      <td className="font-mono tabular-nums">{b.hit_count}</td>
                      <td className="text-[12px] text-[var(--text-muted)]">
                        {b.expires_at ? formatLocalDateTime(b.expires_at) : "Permanent"}
                      </td>
                      <td className="max-w-[240px] truncate text-[12.5px]">{b.reason}</td>
                      <td className="text-right">
                        <ConfirmButton
                          size="xs"
                          variant="secondary"
                          confirmLabel="Confirm unblock"
                          disabled={ipsBusy}
                          onConfirm={() => void handleUnblockIp(b.ip_address)}
                        >
                          Unblock
                        </ConfirmButton>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </DataTableCard>
        </div>
      ) : (
        <AdminAuditPage embedded />
      )}
    </main>
  );
}
