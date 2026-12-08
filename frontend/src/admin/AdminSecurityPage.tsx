import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import Chart from "react-apexcharts";
import type { ApexOptions } from "apexcharts";
import { LoadingMark } from "../components/LoadingMark";
import { useDocumentTitle } from "../lib/documentTitle";
import { api } from "../lib/api";
import { parseUtc } from "../lib/time";
import type { BlockedIpEntry } from "../lib/workspace";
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
  volume_60m: { t: string; count: number }[];
  recent_suspicious: HttpItem[];
  server_time: string;
};

type AiSuggestion = {
  title: string;
  family: string;
  priority: string;
  steps: string[];
};

type AiAnalyze = {
  status: string;
  summary: string;
  suggestions: AiSuggestion[];
  model?: string;
  provider?: string;
  sample_size?: number;
};

type TrafficResponse = {
  items: HttpItem[];
  total: number;
  page: number;
  has_more?: boolean;
};

type Scope = "all" | "flagged";
type ClassFilter = string;
type SevFilter = "" | "info" | "low" | "medium" | "high" | "critical";

const PAGE_SIZE = 40;

const CLASS_META: { key: string; label: string; color: string }[] = [
  { key: "clean", label: "Clean", color: "#94a3b8" },
  { key: "sqli", label: "SQLi", color: "#dc2626" },
  { key: "xss", label: "XSS", color: "#ea580c" },
  { key: "cmd_inject", label: "Cmd", color: "#b91c1c" },
  { key: "path_traversal", label: "LFI", color: "#c2410c" },
  { key: "ssrf", label: "SSRF", color: "#a16207" },
  { key: "ssti", label: "SSTI", color: "#854d0e" },
  { key: "open_redirect", label: "Redirect", color: "#ca8a04" },
  { key: "header_abuse", label: "Headers", color: "#7c3aed" },
  { key: "csrf", label: "CSRF", color: "#d97706" },
  { key: "scanner", label: "Scanner", color: "#0369a1" },
  { key: "auth_anomaly", label: "Auth", color: "#0284c7" },
  { key: "weak_headers", label: "Weak resp", color: "#64748b" },
];

const STATUS_LABEL: Record<Overview["status"], string> = {
  safe: "Safe",
  warning: "Warning",
  critical: "Critical",
};

function formatTime(iso: string) {
  const d = parseUtc(iso) || new Date(NaN);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function classLabel(c: string) {
  const hit = CLASS_META.find((m) => m.key === c);
  if (hit) return hit.label;
  if (c === "general") return "General";
  if (!c || c === "clean") return "Clean";
  return c.replace(/_/g, " ");
}

function statusTone(code: number): string {
  if (code >= 200 && code < 300) return "ok";
  if (code >= 400 && code < 500) return "client";
  if (code >= 500) return "server";
  return "muted";
}

/** Admin Security dashboard — live HTTP telemetry + ApexCharts. */
export type SecTab = "overview" | "events" | "ips";

function normalizeTab(raw: string | null | undefined): SecTab | null {
  if (raw === "overview" || raw === "events" || raw === "ips") return raw;
  if (raw === "traffic" || raw === "audit") return "events";
  return null;
}

export function AdminSecurityPage({ defaultTab = "overview" }: { defaultTab?: SecTab | "audit" | "traffic" } = {}) {
  useDocumentTitle("Security & Audit · VERITAS Admin");
  const [searchParams, setSearchParams] = useSearchParams();
  const normalizedDefault = normalizeTab(defaultTab) || "overview";
  const initialTab = normalizeTab(searchParams.get("tab")) || normalizedDefault;
  const [activeTab, setActiveTab] = useState<SecTab>(initialTab);
  const [eventsView, setEventsView] = useState<"audit" | "traffic">(
    defaultTab === "traffic" || searchParams.get("tab") === "traffic" ? "traffic" : "audit",
  );

  useEffect(() => {
    const raw = searchParams.get("tab");
    const t = normalizeTab(raw);
    if (t) {
      setActiveTab(t);
      if (raw === "traffic") setEventsView("traffic");
      if (raw === "audit") setEventsView("audit");
    } else {
      setActiveTab(normalizedDefault);
    }
  }, [searchParams, normalizedDefault]);

  function selectTab(tab: SecTab) {
    setActiveTab(tab);
    setSearchParams(tab === "overview" ? {} : { tab }, { replace: true });
  }
  const [data, setData] = useState<Overview | null>(null);
  const [traffic, setTraffic] = useState<HttpItem[]>([]);
  const [trafficPage, setTrafficPage] = useState(1);
  const [trafficHasMore, setTrafficHasMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [wsConnected, setWsConnected] = useState(false);
  const [scope, setScope] = useState<Scope>("all");
  const [classFilter, setClassFilter] = useState<ClassFilter>("");
  const [sevFilter, setSevFilter] = useState<SevFilter>("");
  const [pathQuery, setPathQuery] = useState("");
  const [pathDebounced, setPathDebounced] = useState("");
  const [ai, setAi] = useState<AiAnalyze | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  // Phase 6C Active IPS state
  const [blockedIps, setBlockedIps] = useState<BlockedIpEntry[]>([]);
  const [blockedLoading, setBlockedLoading] = useState(false);
  const [newIpAddress, setNewIpAddress] = useState("");
  const [newIpReason, setNewIpReason] = useState("Manual administrative quarantine");
  const [newIpDuration, setNewIpDuration] = useState(60);
  const [ipsActionError, setIpsActionError] = useState<string | null>(null);
  const [ipsActionSubmitting, setIpsActionSubmitting] = useState(false);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const sentinelRef = useRef<HTMLDivElement | null>(null);
  const loadingMoreRef = useRef(false);
  const scopeRef = useRef(scope);
  const classRef = useRef(classFilter);
  const sevRef = useRef(sevFilter);
  const pathRef = useRef(pathDebounced);

  scopeRef.current = scope;
  classRef.current = classFilter;
  sevRef.current = sevFilter;
  pathRef.current = pathDebounced;

  useEffect(() => {
    const t = window.setTimeout(() => setPathDebounced(pathQuery.trim()), 280);
    return () => window.clearTimeout(t);
  }, [pathQuery]);

  const buildTrafficQuery = useCallback((pageNum: number) => {
    const params = new URLSearchParams();
    params.set("page", String(pageNum));
    params.set("page_size", String(PAGE_SIZE));
    if (classRef.current) params.set("classification", classRef.current);
    else if (scopeRef.current === "flagged") params.set("flagged", "true");
    if (sevRef.current) params.set("severity", sevRef.current);
    if (pathRef.current) params.set("q", pathRef.current);
    return `/admin/http-requests?${params.toString()}`;
  }, []);

  const loadBlockedIps = useCallback(async () => {
    setBlockedLoading(true);
    try {
      const res = await api<{ items: BlockedIpEntry[] }>("/admin/security/blocked-ips");
      setBlockedIps(res.items || []);
    } catch {
      // quiet fail for background polling
    } finally {
      setBlockedLoading(false);
    }
  }, []);

  const loadOverview = useCallback(async () => {
    try {
      const [overview, ipsRes] = await Promise.all([
        api<Overview>("/admin/security-overview"),
        api<{ items: BlockedIpEntry[] }>("/admin/security/blocked-ips").catch(() => ({ items: [] })),
      ]);
      setData(overview);
      if (ipsRes.items) {
        setBlockedIps(ipsRes.items);
      }
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);

  const resetTraffic = useCallback(async () => {
    setLoading(true);
    setTrafficPage(1);
    try {
      const [overview, feed, ipsRes] = await Promise.all([
        api<Overview>("/admin/security-overview"),
        api<TrafficResponse>(buildTrafficQuery(1)),
        api<{ items: BlockedIpEntry[] }>("/admin/security/blocked-ips").catch(() => ({ items: [] })),
      ]);
      setData(overview);
      setTraffic(feed.items);
      setTrafficHasMore(Boolean(feed.has_more ?? feed.items.length < feed.total));
      setTrafficPage(1);
      if (ipsRes.items) {
        setBlockedIps(ipsRes.items);
      }
      setError(null);
    } catch (err) {
      setError((err as Error).message);
      setTraffic([]);
      setTrafficHasMore(false);
    } finally {
      setLoading(false);
    }
  }, [buildTrafficQuery]);

  const handleBlockIp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIpAddress.trim()) return;
    setIpsActionSubmitting(true);
    setIpsActionError(null);
    try {
      await api("/admin/security/blocked-ips", {
        method: "POST",
        body: JSON.stringify({
          ip_address: newIpAddress.trim(),
          reason: newIpReason.trim() || "Manual administrative quarantine",
          expires_in_minutes: Number(newIpDuration) || 60,
        }),
      });
      setNewIpAddress("");
      await loadBlockedIps();
    } catch (err) {
      setIpsActionError((err as Error).message);
    } finally {
      setIpsActionSubmitting(false);
    }
  };

  const handleUnblockIp = async (ip: string) => {
    if (!confirm(`Unblock IP address ${ip}?`)) return;
    setIpsActionSubmitting(true);
    setIpsActionError(null);
    try {
      await api(`/admin/security/blocked-ips/${encodeURIComponent(ip)}`, {
        method: "DELETE",
      });
      await loadBlockedIps();
    } catch (err) {
      setIpsActionError((err as Error).message);
    } finally {
      setIpsActionSubmitting(false);
    }
  };

  const overviewTimerRef = useRef<number | null>(null);

  useEffect(() => {
    void resetTraffic();
  }, [scope, classFilter, sevFilter, pathDebounced, resetTraffic]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  // Real-time WebSocket stream for instant security and HTTP telemetry updates
  useEffect(() => {
    if (!autoRefresh) {
      setWsConnected(false);
      return;
    }

    let socket: WebSocket | null = null;
    let pingTimer: number | undefined;
    let isDisposed = false;

    function connect() {
      if (isDisposed) return;
      try {
        const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        const wsUrl = `${protocol}//${window.location.host}/admin/audit-events/ws`;
        socket = new WebSocket(wsUrl);

        socket.onopen = () => {
          if (isDisposed) {
            socket?.close();
            return;
          }
          setWsConnected(true);
          pingTimer = window.setInterval(() => {
            if (socket?.readyState === WebSocket.OPEN) {
              socket.send("ping");
            }
          }, 20000);
        };

        socket.onmessage = (event) => {
          if (isDisposed) return;
          try {
            const parsed = JSON.parse(event.data);
            if (parsed.type === "audit_event" && parsed.event) {
              const ev = parsed.event;
              if (ev.how?.path) {
                const item: HttpItem = {
                  id: ev.id,
                  method: (ev.how.method || "GET").toUpperCase(),
                  path: ev.how.path,
                  status_code: ev.status_code ?? ev.how.status_code ?? 200,
                  duration_ms: 10,
                  ip_address: ev.ip_address,
                  classification:
                    ev.action.startsWith("api_") && ev.action !== "api_request"
                      ? ev.action.replace("api_", "")
                      : ev.action === "rate_limited"
                      ? "auth_anomaly"
                      : "clean",
                  severity: ev.severity || "info",
                  signals: [],
                  created_at: ev.created_at,
                };

                const sc = scopeRef.current;
                const cf = classRef.current;
                const sf = sevRef.current;
                const pq = pathRef.current.toLowerCase();

                const matchesScope = sc === "all" || (sc === "flagged" && item.classification !== "clean");
                const matchesClass = !cf || item.classification === cf;
                const matchesSev = !sf || item.severity.toLowerCase() === sf.toLowerCase();
                const matchesPath = !pq || item.path.toLowerCase().includes(pq);

                if (matchesScope && matchesClass && matchesSev && matchesPath) {
                  setTraffic((prev) => [item, ...prev.filter((i) => i.id !== item.id)]);
                }
                const evPath = String(ev.how.path || "");
                if (!evPath.startsWith("/admin/security") && !overviewTimerRef.current) {
                  overviewTimerRef.current = window.setTimeout(() => {
                    overviewTimerRef.current = null;
                    void loadOverview();
                  }, 3000);
                }
              }
            }
          } catch {
            // ignore non-json
          }
        };

        socket.onclose = () => {
          setWsConnected(false);
          window.clearInterval(pingTimer);
        };
      } catch {
        setWsConnected(false);
      }
    }

    connect();

    return () => {
      isDisposed = true;
      window.clearInterval(pingTimer);
      socket?.close();
    };
  }, [autoRefresh, loadOverview]);

  const loadMore = useCallback(async () => {
    if (loadingMoreRef.current || loading || !trafficHasMore) return;
    loadingMoreRef.current = true;
    setLoadingMore(true);
    const next = trafficPage + 1;
    try {
      const feed = await api<TrafficResponse>(buildTrafficQuery(next));
      setTraffic((prev) => {
        const seen = new Set(prev.map((e) => e.id));
        return [...prev, ...feed.items.filter((e) => !seen.has(e.id))];
      });
      setTrafficHasMore(Boolean(feed.has_more ?? next * PAGE_SIZE < feed.total));
      setTrafficPage(next);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      loadingMoreRef.current = false;
      setLoadingMore(false);
    }
  }, [buildTrafficQuery, loading, trafficHasMore, trafficPage]);

  useEffect(() => {
    const node = sentinelRef.current;
    const root = scrollRef.current;
    if (!node || !root) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) void loadMore();
      },
      { root, rootMargin: "160px", threshold: 0 }
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [loadMore, traffic.length, trafficHasMore]);

  const peak = useMemo(() => Math.max(0, ...(data?.volume_60m || []).map((b) => b.count)), [data?.volume_60m]);
  const cleanPct = useMemo(() => {
    const req = data?.totals_15m.requests || 0;
    if (!req) return 100;
    const clean = data?.totals_15m.by_classification.clean || 0;
    return Math.round((clean / req) * 100);
  }, [data]);

  const classTotal = useMemo(() => classSeriesSum(data), [data]);

  const volumeOptions: ApexOptions = useMemo(() => {
    const max = Math.max(1, ...(data?.volume_60m || []).map((b) => b.count));
    return {
      chart: {
        type: "area",
        toolbar: { show: false },
        animations: { enabled: true, speed: 350 },
        zoom: { enabled: false },
        fontFamily: "inherit",
        background: "transparent",
      },
      dataLabels: { enabled: false },
      stroke: { curve: "smooth", width: 2.5 },
      markers: {
        size: max <= 3 ? 3 : 0,
        colors: ["#0d9488"],
        strokeColors: "#fff",
        strokeWidth: 2,
        hover: { size: 5 },
      },
      fill: {
        type: "gradient",
        gradient: { shadeIntensity: 1, opacityFrom: 0.4, opacityTo: 0.05, stops: [0, 85, 100] },
      },
      colors: ["#0d9488"],
      grid: {
        borderColor: "#e8edf2",
        strokeDashArray: 3,
        padding: { left: 4, right: 8, top: 12, bottom: 0 },
      },
      xaxis: {
        categories: (data?.volume_60m || []).map((b) => {
          const d = parseUtc(b.t) || new Date(b.t);
          return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
        }),
        labels: { show: true, rotate: 0, hideOverlappingLabels: true, style: { colors: "#94a3b8", fontSize: "10px" } },
        axisBorder: { show: false },
        axisTicks: { show: false },
        tickAmount: 6,
      },
      yaxis: {
        min: 0,
        max: Math.max(4, Math.ceil(max * 1.25)),
        forceNiceScale: true,
        tickAmount: 4,
        labels: {
          style: { colors: "#94a3b8", fontSize: "10px" },
          formatter: (v) => String(Math.round(v)),
        },
      },
      tooltip: { theme: "light", y: { formatter: (v) => `${v} req` } },
    };
  }, [data?.volume_60m]);

  const volumeSeries = useMemo(
    () => [{ name: "Requests / min", data: (data?.volume_60m || []).map((b) => b.count) }],
    [data?.volume_60m]
  );

  const classOptions: ApexOptions = useMemo(() => {
    const c = data?.totals_15m.by_classification || {};
    const present = CLASS_META.filter((m) => (c[m.key] || 0) > 0);
    const meta = present.length ? present : CLASS_META.slice(0, 5);
    return {
      chart: { type: "donut", fontFamily: "inherit", animations: { enabled: true }, background: "transparent" },
      labels: meta.map((m) => m.label),
      colors: meta.map((m) => m.color),
      legend: { position: "bottom", fontSize: "10px", markers: { size: 4 }, itemMargin: { horizontal: 4 } },
      dataLabels: { enabled: false },
      plotOptions: {
        pie: {
          donut: {
            size: "72%",
            labels: {
              show: true,
              name: { show: false },
              value: { show: false },
              total: {
                show: true,
                showAlways: true,
                label: "requests",
                fontSize: "11px",
                fontWeight: 600,
                color: "#64748b",
                formatter: () => String(classTotal),
              },
            },
          },
        },
      },
      stroke: { width: 2, colors: ["#fff"] },
      tooltip: { y: { formatter: (v) => `${v}` } },
    };
  }, [classTotal, data?.totals_15m.by_classification]);

  const classSeries = useMemo(() => {
    const c = data?.totals_15m.by_classification || {};
    const present = CLASS_META.filter((m) => (c[m.key] || 0) > 0);
    const meta = present.length ? present : CLASS_META.slice(0, 5);
    return meta.map((m) => c[m.key] || 0);
  }, [data?.totals_15m.by_classification]);

  const sevOptions: ApexOptions = useMemo(
    () => ({
      chart: { type: "bar", toolbar: { show: false }, fontFamily: "inherit", animations: { enabled: true }, background: "transparent" },
      plotOptions: { bar: { borderRadius: 4, columnWidth: "52%", distributed: true } },
      colors: ["#94a3b8", "#0284c7", "#ca8a04", "#ea580c", "#dc2626"],
      dataLabels: { enabled: false },
      legend: { show: false },
      grid: { borderColor: "#e8edf2", strokeDashArray: 3, padding: { left: 0, right: 0 } },
      xaxis: {
        categories: ["Info", "Low", "Med", "High", "Crit"],
        labels: { style: { colors: "#94a3b8", fontSize: "10px" } },
        axisBorder: { show: false },
        axisTicks: { show: false },
      },
      yaxis: {
        min: 0,
        forceNiceScale: true,
        labels: { style: { colors: "#94a3b8", fontSize: "10px" } },
      },
      tooltip: { theme: "light" },
    }),
    []
  );

  const sevSeries = useMemo(() => {
    const s = data?.totals_15m.by_severity || {};
    return [
      {
        name: "Count",
        data: [s.info || 0, s.low || 0, s.medium || 0, s.high || 0, s.critical || 0],
      },
    ];
  }, [data?.totals_15m.by_severity]);

  const runAi = useCallback(async () => {
    setAiLoading(true);
    setAiError(null);
    try {
      const result = await api<AiAnalyze>("/admin/security-analyze", { method: "POST", body: "{}" });
      setAi(result);
      if (result.status === "skipped_no_key") {
        setAiError(result.summary);
      }
    } catch (err) {
      setAiError((err as Error).message);
    } finally {
      setAiLoading(false);
    }
  }, []);

  const status = data?.status || "safe";
  // auto-run once when overview first shows elevated traffic
  useEffect(() => {
    if (!data || ai || aiLoading) return;
    if ((data.totals_15m.suspicious || 0) > 0) {
      void runAi();
    }
  }, [data, ai, aiLoading, runAi]);

  if (loading && !data) {
    return (
      <main className="admin-main sec-dash">
        <LoadingMark label="Loading security overview…" />
      </main>
    );
  }

  return (
    <main className="admin-main sec-dash">
      <header className="sec-dash-head">
        <div>
          <div className="eyebrow">SOC &amp; Compliance</div>
          <h1>Security &amp; Audit</h1>
        </div>
        <div className="sec-dash-actions">
          <label className="sec-auto">
            <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
            <span>Live {wsConnected && autoRefresh ? "(WS)" : ""}</span>
          </label>
        </div>
      </header>

      {error ? (
        <div className="notice error" role="alert">
          {error}
        </div>
      ) : null}

      <div className="admin-split">
        <aside className="admin-side-nav" aria-label="Security and audit navigation">
          <div className="admin-side-group">
            <div className="admin-side-label">Monitoring &amp; Forensics</div>
            <button
              type="button"
              className={`admin-side-item ${activeTab === "overview" ? "active" : ""}`}
              onClick={() => selectTab("overview")}
            >
              <span>Overview &amp; AI</span>
            </button>
            <button
              type="button"
              className={`admin-side-item ${activeTab === "events" ? "active" : ""}`}
              onClick={() => selectTab("events")}
            >
              <span>Audit &amp; Traffic</span>
              <span className="admin-side-count">{data?.totals_15m.requests ?? 0}</span>
            </button>
          </div>
          <div className="admin-side-group">
            <div className="admin-side-label">Defense</div>
            <button
              type="button"
              className={`admin-side-item ${activeTab === "ips" ? "active" : ""}`}
              onClick={() => selectTab("ips")}
            >
              <span>IPS &amp; Blocked IPs</span>
              <span className="admin-side-count">{blockedIps.filter((b) => b.active).length}</span>
            </button>
          </div>
        </aside>

        <div className="admin-split-content">
      {activeTab === "overview" && (
        <>

      <section className="sec-metrics" aria-label="Key metrics">
        <article>
          <small>Status</small>
          <b className={`sec-metric-status sec-metric-${status}`}>{STATUS_LABEL[status]}</b>
          <span>{data?.reason || "—"}</span>
        </article>
        <article>
          <small>Requests · 15m</small>
          <b>{data?.totals_15m.requests ?? 0}</b>
          <span>Peak {peak}/min · last hour</span>
        </article>
        <article>
          <small>Flagged · 15m</small>
          <b>{data?.totals_15m.suspicious ?? 0}</b>
          <span>
            {CLASS_META.filter((m) => m.key !== "clean" && (data?.totals_15m.by_classification?.[m.key] || 0) > 0)
              .slice(0, 4)
              .map((m) => `${m.label} ${data?.totals_15m.by_classification?.[m.key] ?? 0}`)
              .join(" · ") || "No attack families yet"}
          </span>
        </article>
        <article>
          <small>Clean rate</small>
          <b>{cleanPct}%</b>
          <span>{data?.totals_15m.by_classification.clean ?? 0} clean of {data?.totals_15m.requests ?? 0}</span>
        </article>
      </section>

      <section className="sec-charts">
        <div className="sec-panel sec-chart-wide">
          <div className="sec-panel-head">
            <h2>Request volume</h2>
            <span>
              {peak}/min peak · last 60m
            </span>
          </div>
          <Chart options={volumeOptions} series={volumeSeries} type="area" height={228} />
        </div>
        <div className="sec-chart-side">
          <div className="sec-panel">
            <div className="sec-panel-head">
              <h2>Classification</h2>
              <span>{classTotal} · 15m</span>
            </div>
            <Chart options={classOptions} series={classSeries} type="donut" height={210} />
          </div>
          <div className="sec-panel">
            <div className="sec-panel-head">
              <h2>Severity</h2>
              <span>15m</span>
            </div>
            <Chart options={sevOptions} series={sevSeries} type="bar" height={188} />
          </div>
        </div>
      </section>

      <section className="sec-ai">
        <div className="sec-ai-head">
          <div>
            <h2>AI security agent</h2>
            <p>Analyzes live HTTP classifications and suggests countermeasures.</p>
          </div>
          <button type="button" className="btn primary" onClick={() => void runAi()} disabled={aiLoading}>
            {aiLoading ? "Analyzing…" : ai ? "Re-analyze" : "Analyze traffic"}
          </button>
        </div>

        {aiError && !ai?.suggestions?.length ? (
          <p className="sec-ai-msg">{aiError}</p>
        ) : null}

        {aiLoading && !ai ? <p className="sec-ai-msg">Agent is reviewing the last 15 minutes of traffic…</p> : null}

        {ai && ai.status !== "skipped_no_key" ? (
          <div className="sec-ai-body">
            <p className="sec-ai-summary">{ai.summary}</p>
            {ai.model ? <span className="sec-ai-meta">Model · {ai.model}</span> : null}
            {ai.suggestions?.length ? (
              <div className="sec-cm-grid">
                {ai.suggestions.map((s) => (
                  <article key={`${s.title}-${s.family}`} className="sec-cm-card">
                    <div className="sec-ai-card-top">
                      <b>{s.title}</b>
                      <span className={`audit-sev sev-${s.priority}`}>{s.priority.toUpperCase()}</span>
                    </div>
                    <small className={`sec-class sec-class-${s.family}`}>{classLabel(s.family)}</small>
                    <ul>
                      {s.steps.map((step) => (
                        <li key={step}>{step}</li>
                      ))}
                    </ul>
                  </article>
                ))}
              </div>
            ) : (
              <p className="sec-ai-msg">No specific countermeasures returned. Try again after more traffic.</p>
            )}
          </div>
        ) : null}

        {!ai && !aiLoading && !aiError ? (
          <p className="sec-ai-msg">Run the agent to get tailored countermeasures for current traffic.</p>
        ) : null}
      </section>
        </>
      )}

      {activeTab === "ips" && (
      <section className="sec-panel" style={{ marginBottom: "1.5rem", padding: "1.25rem", background: "var(--surface)", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
        <div className="sec-panel-head" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.75rem" }}>
          <div>
            <h2 style={{ display: "flex", alignItems: "center", gap: "0.5rem", margin: 0, fontSize: "1.1rem" }}>
              <span>Quarantined IPs (Active IPS)</span>
              {blockedIps.filter((b) => b.active).length > 0 && (
                <span className="audit-sev sev-critical" style={{ fontSize: "11px", padding: "2px 8px", borderRadius: "12px" }}>
                  {blockedIps.filter((b) => b.active).length} Active Block{blockedIps.filter((b) => b.active).length > 1 ? "s" : ""}
                </span>
              )}
            </h2>
            <p style={{ margin: "4px 0 0", fontSize: "0.85rem", color: "var(--muted)" }}>
              Automated quarantine triggers when an IP exceeds 5 attack signals within 60 seconds (60-minute quarantine). Pre-routing 403 block enforced.
            </p>
          </div>
          <button type="button" className="btn ghost" onClick={() => void loadBlockedIps()} disabled={blockedLoading}>
            {blockedLoading ? "Refreshing…" : "Refresh IPS"}
          </button>
        </div>

        {ipsActionError && (
          <div className="notice error" style={{ margin: "1rem 0" }} role="alert">
            {ipsActionError}
          </div>
        )}

        <form onSubmit={handleBlockIp} style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap", alignItems: "flex-end", margin: "1rem 0", padding: "0.85rem", background: "var(--bg)", borderRadius: "var(--radius)" }}>
          <div style={{ flex: "1 1 180px" }}>
            <label style={{ display: "block", fontSize: "0.75rem", fontWeight: 600, color: "var(--muted)", marginBottom: "4px" }}>
              IP Address
            </label>
            <input
              type="text"
              placeholder="e.g. 198.51.100.44"
              value={newIpAddress}
              onChange={(e) => setNewIpAddress(e.target.value)}
              required
              style={{ width: "100%", padding: "6px 10px", borderRadius: "var(--radius-sm)", border: "1px solid var(--line)" }}
            />
          </div>
          <div style={{ flex: "2 1 240px" }}>
            <label style={{ display: "block", fontSize: "0.75rem", fontWeight: 600, color: "var(--muted)", marginBottom: "4px" }}>
              Reason
            </label>
            <input
              type="text"
              placeholder="Reason for block"
              value={newIpReason}
              onChange={(e) => setNewIpReason(e.target.value)}
              style={{ width: "100%", padding: "6px 10px", borderRadius: "var(--radius-sm)", border: "1px solid var(--line)" }}
            />
          </div>
          <div style={{ flex: "0 0 110px" }}>
            <label style={{ display: "block", fontSize: "0.75rem", fontWeight: 600, color: "var(--muted)", marginBottom: "4px" }}>
              Duration (min)
            </label>
            <input
              type="number"
              min={1}
              max={525600}
              value={newIpDuration}
              onChange={(e) => setNewIpDuration(Number(e.target.value))}
              style={{ width: "100%", padding: "6px 10px", borderRadius: "var(--radius-sm)", border: "1px solid var(--line)" }}
            />
          </div>
          <button type="submit" className="btn primary" disabled={ipsActionSubmitting || !newIpAddress.trim()}>
            {ipsActionSubmitting ? "Quarantining…" : "Quarantine IP"}
          </button>
        </form>

        {!blockedIps.length ? (
          <p className="sec-empty" style={{ margin: "1rem 0" }}>No IP addresses are currently quarantined.</p>
        ) : (
          <div className="table-wrap sec-table-wrap">
            <table className="audit-table">
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>Status</th>
                  <th>Category</th>
                  <th>Hits</th>
                  <th>Blocked At</th>
                  <th>Expires At</th>
                  <th>Reason</th>
                  <th>Created By</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {blockedIps.map((b) => (
                  <tr key={b.ip_address}>
                    <td>
                      <b className="audit-mono">{b.ip_address}</b>
                    </td>
                    <td>
                      <span className={`audit-sev ${b.active ? "sev-critical" : "sev-info"}`}>
                        {b.active ? "BLOCKED" : "EXPIRED"}
                      </span>
                    </td>
                    <td>
                      <span className={`sec-class sec-class-${b.attack_category}`}>
                        {classLabel(b.attack_category)}
                      </span>
                    </td>
                    <td>
                      <span className="audit-mono">{b.hit_count}</span>
                    </td>
                    <td>
                      <small>{b.blocked_at ? formatTime(b.blocked_at) : "—"}</small>
                    </td>
                    <td>
                      <small>{b.expires_at ? formatTime(b.expires_at) : "Permanent"}</small>
                    </td>
                    <td style={{ maxWidth: "220px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={b.reason}>
                      {b.reason}
                    </td>
                    <td>
                      <small className="audit-mono">{b.created_by}</small>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn ghost"
                        style={{ fontSize: "12px", padding: "3px 8px", color: "var(--danger)" }}
                        onClick={() => void handleUnblockIp(b.ip_address)}
                        disabled={ipsActionSubmitting}
                      >
                        Unblock
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      )}

      {activeTab === "events" && (
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, marginBottom: 14, flexWrap: "wrap" }}>
            <div className="audit-seg" role="group" aria-label="Log stream view">
              <button
                type="button"
                className={eventsView === "audit" ? "active" : ""}
                onClick={() => setEventsView("audit")}
              >
                Audit Trail (Identity &amp; Governance)
              </button>
              <button
                type="button"
                className={eventsView === "traffic" ? "active" : ""}
                onClick={() => setEventsView("traffic")}
              >
                HTTP Traffic ({data?.totals_15m.requests ?? 0} · 15m)
              </button>
            </div>
          </div>

          {eventsView === "audit" ? (
            <AdminAuditPage embedded />
          ) : (
      <section className="sec-traffic">
        <div className="sec-traffic-toolbar">
          <div className="sec-panel-head">
            <h2>HTTP traffic</h2>
          </div>
          <div className="sec-filters">
            <div className="audit-seg" role="group" aria-label="Scope">
              <button type="button" className={scope === "all" ? "active" : ""} onClick={() => setScope("all")}>
                All
              </button>
              <button type="button" className={scope === "flagged" ? "active" : ""} onClick={() => setScope("flagged")}>
                Flagged
              </button>
            </div>
            <select
              className="sec-select"
              aria-label="Classification"
              value={classFilter}
              onChange={(e) => setClassFilter(e.target.value as ClassFilter)}
            >
              <option value="">Any class</option>
              {CLASS_META.map((m) => (
                <option key={m.key} value={m.key}>
                  {m.label}
                </option>
              ))}
            </select>
            <select
              className="sec-select"
              aria-label="Severity"
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value as SevFilter)}
            >
              <option value="">Any severity</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <input
              type="search"
              className="sec-search"
              placeholder="Filter path…"
              value={pathQuery}
              onChange={(e) => setPathQuery(e.target.value)}
              aria-label="Filter path"
            />
          </div>
        </div>

        {!traffic.length ? (
          <p className="sec-empty">No requests match the current filters.</p>
        ) : (
          <div className="table-wrap sec-table-wrap sec-traffic-scroll" ref={scrollRef} role="feed" aria-busy={loadingMore}>
            <table className="audit-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Request</th>
                  <th>Code</th>
                  <th>ms</th>
                  <th>Class</th>
                  <th>Severity</th>
                  <th>IP</th>
                </tr>
              </thead>
              <tbody>
                {traffic.map((row) => (
                  <tr key={row.id} className={row.classification !== "clean" ? "sec-row-flag" : undefined}>
                    <td>
                      <span className="audit-time">
                        <b>{formatTime(row.created_at)}</b>
                      </span>
                    </td>
                    <td>
                      <span className="audit-person">
                        <b className="audit-mono">
                          {row.method} {row.path}
                        </b>
                        <small>{row.signals?.[0] || "—"}</small>
                      </span>
                    </td>
                    <td>
                      <span className={`audit-status status-${statusTone(row.status_code)}`}>{row.status_code}</span>
                    </td>
                    <td>
                      <span className="audit-mono">{row.duration_ms}</span>
                    </td>
                    <td>
                      <span className={`sec-class sec-class-${row.classification}`}>{classLabel(row.classification)}</span>
                    </td>
                    <td>
                      <span className={`audit-sev sev-${row.severity}`}>{row.severity.toUpperCase()}</span>
                    </td>
                    <td>
                      <b className="audit-mono">{row.ip_address || "—"}</b>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div ref={sentinelRef} className="sec-sentinel" aria-hidden="true" />
            {loadingMore ? <p className="sec-load-more">Loading more…</p> : null}
            {!trafficHasMore ? <p className="sec-load-more">End of traffic</p> : null}
          </div>
        )}
      </section>
          )}
        </div>
      )}
        </div>
      </div>
    </main>
  );
}

function classSeriesSum(data: Overview | null) {
  const c = data?.totals_15m.by_classification || {};
  return CLASS_META.reduce((sum, m) => sum + (c[m.key] || 0), 0);
}
