import { useEffect, useMemo, useState } from "react";
import {
  RiArrowRightLine,
  RiBugLine,
  RiCheckLine,
  RiCommandLine,
  RiDeleteBinLine,
  RiFolderShield2Line,
  RiGithubFill,
  RiHomeLine,
  RiPlayFill,
  RiPushpinLine,
  RiRadarLine,
  RiSettings4Line,
  RiShieldCheckLine,
  RiShieldKeyholeLine,
  RiSideBarLine,
  RiTerminalBoxLine,
  RiUnpinLine,
} from "@remixicon/react";
import {
  ActionMenu,
  AiBadge,
  AlertBanner,
  Badge,
  BrandLockup,
  BrandPrismMark,
  Button,
  ChartFrame,
  Checkbox,
  ComplianceScoreCard,
  ConfirmButton,
  ConfirmDialog,
  CopyButton,
  Counter,
  DataTableCard,
  DonutDistributionChart,
  HalfGaugeChart,
  Kbd,
  KpiGrid,
  LottieLoader,
  Modal,
  Panel,
  PasswordField,
  PipelineFunnelChart,
  RiskMatrixChart,
  SearchField,
  SegmentedSwitch,
  SelectField,
  SeverityBadge,
  StackedSeverityBarChart,
  SuccessBadge,
  Switch,
  Tabs,
  TextField,
  ThemeToggle,
  TrendAreaChart,
  UnifiedDiffViewer,
  useToast,
} from "@/design-system";
import type { KpiItem, RiskCellCoord } from "@/design-system";
import { ScanTimelineBar } from "@/components/ScanTimelineBar";
import type { NavSidebarMode } from "@/lib/navPreference";
import { readPreferences, writePreferences } from "@/lib/preferences";
import { applyTheme, useThemeMode } from "@/lib/theme";
import type { Finding, Scan } from "@/lib/workspace";

const SAMPLE_FINDINGS: Finding[] = [
  {
    id: "uk-1",
    scan_id: "s1",
    engine: "semgrep",
    vuln_family: "injection",
    severity: "critical",
    title: "Unsanitized SQL interpolation in report query builder",
    file_path: "backend/app/services/query.py",
    line_start: 42,
    risk_score: 9.6,
    status: "open",
    cve_id: "CVE-2024-21626",
    epss_score: 0.87,
    engine_count: 3,
    confidence_level: "high",
  },
  {
    id: "uk-2",
    scan_id: "s1",
    engine: "trivy",
    vuln_family: "container",
    severity: "high",
    title: "Base image openssl remote buffer overflow",
    file_path: "Dockerfile",
    line_start: 1,
    risk_score: 8.1,
    status: "open",
    cve_id: "CVE-2024-5535",
    epss_score: 0.24,
    engine_count: 2,
    confidence_level: "high",
  },
  {
    id: "uk-3",
    scan_id: "s1",
    engine: "bandit",
    vuln_family: "crypto",
    severity: "medium",
    title: "Weak SHA-1 hash fallback for artifact signature check",
    file_path: "backend/app/core/verify.py",
    line_start: 19,
    risk_score: 5.4,
    status: "open",
    epss_score: 0.04,
    engine_count: 1,
    confidence_level: "medium",
  },
  {
    id: "uk-4",
    scan_id: "s1",
    engine: "gitleaks",
    vuln_family: "secrets",
    severity: "high",
    title: "Stripe test key fixture matched entropy threshold",
    file_path: "tests/fixtures/webhooks.json",
    line_start: 7,
    risk_score: 7.2,
    status: "open",
    epss_score: 0.11,
    engine_count: 2,
    confidence_level: "high",
  },
  {
    id: "uk-5",
    scan_id: "s1",
    engine: "checkov",
    vuln_family: "iac",
    severity: "low",
    title: "Terraform S3 bucket missing access logging block",
    file_path: "infra/storage.tf",
    line_start: 88,
    risk_score: 2.8,
    status: "open",
    epss_score: 0.008,
    engine_count: 1,
    confidence_level: "low",
  },
];

const SAMPLE_DIFF = `--- a/backend/app/services/query.py
+++ b/backend/app/services/query.py
@@ -39,6 +39,7 @@ def fetch_project_audit(db: Session, project_id: str, limit: int):
-    sql = f"SELECT * FROM audit_events WHERE project_id = '{project_id}' LIMIT {limit}"
-    return db.execute(text(sql)).fetchall()
+    stmt = text("SELECT * FROM audit_events WHERE project_id = :pid LIMIT :lim")
+    return db.execute(stmt, {"pid": project_id, "lim": limit}).fetchall()`;

const SAMPLE_LIVE_SCAN: Scan = {
  id: "demo-live-scan",
  project_id: "demo-proj",
  target: "veritas/core-api",
  source: "github_repo",
  status: "running",
  created_at: new Date().toISOString(),
  started_at: new Date(Date.now() - 28000).toISOString(),
  eta_seconds: 18,
  progress: {
    phase: "semgrep",
    label: "Reading through the code…",
    percent: 62,
    eta_remaining_seconds: 18,
    findings_so_far: 5,
    logs: [
      { t: "1", msg: "Checked out @8a12f0b" },
      { t: "2", msg: "Found 2 potential secret exposure(s)" },
      { t: "3", msg: "Found 1 dependency issue(s)" },
      { t: "4", msg: "Reading through the code…" },
    ],
    steps: [
      { id: "clone", label: "Repository Sync", status: "completed", findings_count: 0, detail: "Checked out main @8a12f0b" },
      {
        id: "secrets",
        label: "Secrets & Credentials",
        status: "completed",
        findings_count: 2,
        by_severity: { critical: 1, high: 1 },
        recent_findings: [
          { title: "AWS secret access key literal detected", severity: "critical", location: ".env.ci:14" },
          { title: "Stripe webhook secret matched entropy check", severity: "high", location: "tests/hooks.json:7" },
        ],
        detail: "Found 2 secret exposures",
      },
      {
        id: "sca",
        label: "Dependencies & CVEs",
        status: "completed",
        findings_count: 1,
        by_severity: { high: 1 },
        recent_findings: [
          { title: "openssl CVE-2024-5535 buffer over-read", severity: "high", location: "Dockerfile:1" },
        ],
        detail: "Found 1 vulnerable dependency",
      },
      {
        id: "sast",
        label: "Static Code Analysis",
        status: "running",
        findings_count: 2,
        by_severity: { critical: 1, medium: 1 },
        recent_findings: [
          { title: "Unsanitized SQL interpolation in report query", severity: "critical", location: "backend/app/services/query.py:42" },
          { title: "Weak SHA-1 signature fallback", severity: "medium", location: "backend/app/core/verify.py:19" },
        ],
        detail: "Inspecting Python & TS AST trees…",
      },
      { id: "iac", label: "IaC, Containers & CI/CD", status: "pending", findings_count: 0, detail: "Queued" },
      { id: "sbom", label: "SBOM & Licenses", status: "pending", findings_count: 0, detail: "Queued" },
      { id: "dast", label: "Live Web Probe", status: "skipped", findings_count: 0, detail: "No staging URL set" },
      { id: "correlate", label: "Threat Intel & Correlation", status: "pending", findings_count: 0, detail: "Queued" },
      { id: "reporting", label: "Report & AI Summary", status: "pending", findings_count: 0, detail: "Queued" },
    ],
  },
};

export function UiKitPage() {
  const toast = useToast();
  const resolvedTheme = useThemeMode();

  const [sectionTab, setSectionTab] = useState("all");
  const [chartMode, setChartMode] = useState<"area" | "bar">("area");
  const [scopeSwitch, setScopeSwitch] = useState("full");
  const [matrixCell, setMatrixCell] = useState<RiskCellCoord | null>(null);

  const [search, setSearch] = useState("");
  const [detentCount, setDetentCount] = useState(0);
  const [verifyState, setVerifyState] = useState<"idle" | "checking" | "verified">("idle");
  const [loadingBtn, setLoadingBtn] = useState(false);

  const [repoName, setRepoName] = useState("veritas/core-api");
  const [tokenInput, setTokenInput] = useState("ghp_veritas_9a18f3b2c4e7");
  const [engineSelect, setEngineSelect] = useState("semgrep");
  const [autofixCheck, setAutofixCheck] = useState(true);
  const [epssSwitch, setEpssSwitch] = useState(true);

  const [diffModalOpen, setDiffModalOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [demoNavMode, setDemoNavMode] = useState<NavSidebarMode>("hover");
  const [demoManualCollapsed, setDemoManualCollapsed] = useState(false);
  const [demoHoverExpanded, setDemoHoverExpanded] = useState(false);
  const [demoCompact, setDemoCompact] = useState(() => readPreferences().density === "compact");
  const [demoReducedMotion, setDemoReducedMotion] = useState(() => readPreferences().motion === "reduced");

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const triggerVerifyChain = () => {
    if (verifyState === "checking") return;
    setVerifyState("checking");
    window.setTimeout(() => {
      setVerifyState("verified");
      toast.push("SHA-256 ledger chain verified cleanly", "success");
    }, 520);
  };

  const triggerLoadingDemo = () => {
    setLoadingBtn(true);
    window.setTimeout(() => {
      setLoadingBtn(false);
      toast.push("Deterministic triage pipeline ready", "info");
    }, 700);
  };

  const visibleFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return SAMPLE_FINDINGS.filter((f) => {
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        (f.file_path || "").toLowerCase().includes(q) ||
        f.engine.toLowerCase().includes(q) ||
        f.severity.toLowerCase().includes(q)
      );
    });
  }, [search]);

  const kpis: KpiItem[] = [
    {
      label: "Canonical Exposure",
      value: 27,
      icon: RiRadarLine,
      delta: "4 Critical",
      deltaTone: "critical",
      subtitle: "Deduped from 48 raw signals",
    },
    {
      label: "AutoFix Confidence",
      value: "94.2%",
      icon: RiShieldCheckLine,
      delta: "+11.4%",
      deltaTone: "success",
      subtitle: "Verified patch synthesis",
    },
    {
      label: "Contrast Compliance",
      value: "19.9:1",
      icon: RiShieldKeyholeLine,
      delta: "WCAG AAA",
      deltaTone: "low",
      subtitle: resolvedTheme === "dark" ? "#000000 Deep Black" : "#FAFAFA Paper Light",
    },
    {
      label: "Tactile Detent",
      value: `${detentCount}×`,
      icon: RiTerminalBoxLine,
      delta: "90ms snap",
      deltaTone: "medium",
      subtitle: "Physical micro-press telemetry",
    },
  ];

  const commandActions = [
    {
      id: "theme-light",
      label: "Switch Polarity → Pure Light (#FAFAFA)",
      shortcut: "L",
      run: () => {
        applyTheme("light");
        toast.push("Switched to Pure Light (#FAFAFA)", "info");
      },
    },
    {
      id: "theme-dark",
      label: "Switch Polarity → Deep Black (#000000)",
      shortcut: "D",
      run: () => {
        applyTheme("dark");
        toast.push("Switched to Deep Black (#000000)", "info");
      },
    },
    {
      id: "open-diff",
      label: "Inspect Unified Remediation Diff Modal",
      shortcut: "G",
      run: () => setDiffModalOpen(true),
    },
    {
      id: "open-confirm",
      label: "Trigger Active IPS Quarantine Dialog",
      shortcut: "Q",
      run: () => setConfirmOpen(true),
    },
    {
      id: "tab-charts",
      label: "Jump to Telemetry & Visualizations",
      shortcut: "3",
      run: () => setSectionTab("charts"),
    },
  ].filter((item) => !cmdQuery.trim() || item.label.toLowerCase().includes(cmdQuery.trim().toLowerCase()));

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Top Sticky Architectural Header */}
      <header className="sticky top-0 z-30 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/90 backdrop-blur-md">
        <div className="flex h-14 w-full items-center justify-between gap-4 px-4 sm:px-6 lg:px-7">
          <div className="flex items-center gap-3">
            <BrandLockup />
            <span className="hidden h-4 w-px bg-[var(--border-subtle)] sm:inline-block" aria-hidden="true" />
            <span className="hidden font-mono text-[11px] font-semibold tracking-[0.08em] text-[var(--text-muted)] uppercase sm:inline">
              UI Kit v2 · Swiss Razor
            </span>
          </div>

          <div className="hidden md:block">
            <Tabs
              ariaLabel="UI Kit sections"
              size="sm"
              value={sectionTab}
              onChange={setSectionTab}
              items={[
                { id: "all", label: "All Systems" },
                { id: "controls", label: "Controls & Motion" },
                { id: "charts", label: "Telemetry" },
                { id: "nav", label: "Navigation & Table" },
              ]}
            />
          </div>

          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="xs"
              leadingIcon={RiCommandLine}
              onClick={() => setCmdOpen(true)}
            >
              <span className="hidden sm:inline">Palette</span>
              <Kbd>⌘K</Kbd>
            </Button>
            <ThemeToggle appearance="icon" />
          </div>
        </div>
      </header>

      <main className="flex w-full flex-col gap-6 px-4 py-5 sm:px-6 lg:px-7">
        {/* Swiss Monolith Editorial Masthead */}
        <section className="v-panel-calibrated overflow-hidden rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
          <div className="grid grid-cols-1 lg:grid-cols-12">
            <div className="flex flex-col justify-between gap-5 p-6 sm:p-8 lg:col-span-8">
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-mono text-[11px] font-semibold tracking-[0.12em] text-[var(--sev-crit-ink)] uppercase">
                    Security Design System · Zero-Clutter Polarity
                  </span>
                  <span className="h-3 w-px bg-[var(--border-subtle)]" aria-hidden="true" />
                  <span className="font-mono text-[11px] text-[var(--text-muted)]">
                    {resolvedTheme === "dark" ? "#000000 Deep Black" : "#FAFAFA Paper Light"}
                  </span>
                </div>

                <h1 className="m-0 max-w-[20ch] text-[clamp(1.85rem,3.4vw,2.75rem)] leading-[1.04] font-bold tracking-[-0.04em] text-[var(--text-primary)]">
                  Engineered for pure <span className="text-[var(--accent)]">velocity</span> and razor contrast.
                </h1>

                <p className="m-0 max-w-[62ch] text-[13.5px] leading-[1.6] text-[var(--text-secondary)]">
                  1px zinc hairlines, Plus Jakarta Sans display geometry, JetBrains Mono tabular telemetry, and
                  90ms physical press detents built across isolated user and admin workspaces.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 pt-1">
                <Button
                  variant="primary"
                  size="md"
                  leadingIcon={RiPlayFill}
                  onClick={() => {
                    setDetentCount((c) => c + 1);
                    toast.push("Primary trigger engaged (90ms physical press)", "info");
                  }}
                >
                  Trigger Scan ({detentCount})
                </Button>

                <ConfirmButton
                  variant="secondary"
                  size="md"
                  confirmLabel="Click again to dispatch"
                  onConfirm={() => toast.push("Two-step confirmation committed cleanly", "success")}
                >
                  Arm Two-Step Action
                </ConfirmButton>

                <Button variant="outline" size="md" leadingIcon={RiGithubFill} onClick={() => setDiffModalOpen(true)}>
                  Inspect Diff
                </Button>

                <Button variant="ghost" size="md" trailingIcon={RiArrowRightLine} onClick={() => setCmdOpen(true)}>
                  Quick Palette
                </Button>
              </div>
            </div>

            {/* Right Architectural Spec Readout */}
            <div className="flex flex-col justify-between gap-4 border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 p-6 lg:col-span-4 lg:border-t-0 lg:border-l">
              <div className="flex flex-col gap-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10.5px] font-semibold tracking-[0.1em] text-[var(--text-muted)] uppercase">
                    Live Token Telemetry
                  </span>
                  <SuccessBadge>WCAG AAA</SuccessBadge>
                </div>

                <div className="divide-y divide-[var(--border-subtle)] rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
                  <div className="flex items-center justify-between px-3 py-2 text-[12px]">
                    <span className="text-[var(--text-muted)]">Sans Geometry</span>
                    <span className="font-semibold tracking-[-0.02em]">Plus Jakarta Sans</span>
                  </div>
                  <div className="flex items-center justify-between px-3 py-2 text-[12px]">
                    <span className="text-[var(--text-muted)]">Numeric / SHA</span>
                    <span className="font-mono font-medium tabular-nums">JetBrains Mono</span>
                  </div>
                  <div className="flex items-center justify-between px-3 py-2 text-[12px]">
                    <span className="text-[var(--text-muted)]">Button Detent</span>
                    <span className="font-mono text-[11.5px] text-[var(--accent)]">scale(0.97) · 90ms</span>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-3">
                <button
                  type="button"
                  onClick={triggerVerifyChain}
                  className="inline-flex cursor-pointer items-center gap-2 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] font-semibold text-[var(--text-primary)] transition-[transform,border-color] duration-100 hover:border-[var(--border-control)] active:scale-[0.97]"
                >
                  {verifyState === "verified" ? (
                    <RiCheckLine className="size-3.5 text-[var(--status-ok-ink)]" aria-hidden="true" />
                  ) : (
                    <RiShieldCheckLine className="size-3.5 text-[var(--accent)]" aria-hidden="true" />
                  )}
                  <span>
                    {verifyState === "checking"
                      ? "Verifying SHA-256…"
                      : verifyState === "verified"
                        ? "Chain Verified"
                        : "Verify Chain"}
                  </span>
                </button>

                <CopyButton value="sha256:9f84c20d8e1a7b39f41e" label="Copy SHA" size="xs" />
              </div>
            </div>
          </div>
        </section>

        {/* Responsive Mobile Tabs */}
        <div className="md:hidden">
          <Tabs
            ariaLabel="UI Kit sections mobile"
            size="sm"
            value={sectionTab}
            onChange={setSectionTab}
            items={[
              { id: "all", label: "All" },
              { id: "controls", label: "Controls" },
              { id: "charts", label: "Charts" },
              { id: "nav", label: "Nav & Table" },
            ]}
          />
        </div>

        {/* Architectural KPI Strip */}
        <KpiGrid items={kpis} />

        {/* Section 1: Controls, Physics, Badges & Forms */}
        {(sectionTab === "all" || sectionTab === "controls") && (
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Panel className="flex flex-col gap-5 xl:col-span-6">
              <div className="flex items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
                <div>
                  <h2 className="m-0 text-[15px] font-bold tracking-[-0.02em]">Tactile Push Physics &amp; Badges</h2>
                  <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-muted)]">
                    Hairline specular top rim with crisp 90ms press feedback and zero chunky lip shadows.
                  </p>
                </div>
                <Badge size="sm" mono>
                  6 Variants
                </Badge>
              </div>

              <div className="flex flex-col gap-2">
                <span className="font-mono text-[10.5px] font-semibold tracking-[0.08em] text-[var(--text-muted)] uppercase">
                  Button Polarity Matrix
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="primary" onClick={() => toast.push("Primary contrast invariant: AAA", "info")}>
                    Primary CTA
                  </Button>
                  <Button variant="secondary" onClick={() => toast.push("Secondary neutral surface", "info")}>
                    Secondary
                  </Button>
                  <Button variant="outline">Outline</Button>
                  <Button variant="ghost">Ghost</Button>
                  <Button variant="danger" leadingIcon={RiDeleteBinLine} onClick={() => setConfirmOpen(true)}>
                    Danger Modal
                  </Button>
                  <Button variant="success" leadingIcon={RiCheckLine}>
                    Approve
                  </Button>
                  <Button variant="primary" loading={loadingBtn} onClick={triggerLoadingDemo}>
                    Async Load
                  </Button>
                  <Button variant="secondary" disabled>
                    Disabled
                  </Button>
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <span className="font-mono text-[10.5px] font-semibold tracking-[0.08em] text-[var(--text-muted)] uppercase">
                  Size Scale &amp; Micro-Confirmations
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="secondary" size="xs">
                    Extra Small
                  </Button>
                  <Button variant="secondary" size="sm">
                    Small
                  </Button>
                  <Button variant="secondary" size="md">
                    Medium
                  </Button>
                  <ConfirmButton
                    variant="danger"
                    size="sm"
                    confirmLabel="Confirm Revoke?"
                    onConfirm={() => toast.push("Token revoked via 2-step arm", "success")}
                  >
                    Revoke Token
                  </ConfirmButton>
                  <CopyButton value="CVE-2024-21626" label="Copy CVE" size="sm" />
                </div>
              </div>

              <div className="flex flex-col gap-2.5 border-t border-[var(--border-subtle)] pt-4">
                <span className="font-mono text-[10.5px] font-semibold tracking-[0.08em] text-[var(--text-muted)] uppercase">
                  Airy Typographic Badges &amp; Shortcuts
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity="critical" />
                  <SeverityBadge severity="high" />
                  <SeverityBadge severity="medium" />
                  <SeverityBadge severity="low" />
                  <SeverityBadge severity="info" />
                  <AiBadge>AI Triage</AiBadge>
                  <SuccessBadge>Clean</SuccessBadge>
                  <Counter tone="primary">12</Counter>
                  <Counter>48</Counter>
                  <Kbd>⌘K</Kbd>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-4">
                <div>
                  <span className="font-mono text-[10.5px] font-semibold tracking-[0.08em] text-[var(--text-muted)] uppercase">
                    Lottie Motion Loaders
                  </span>
                  <p className="m-0 mt-0.5 text-[12px] text-[var(--text-muted)]">
                    Default workspace pulse &amp; active scan analyzer loops.
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <LottieLoader size="xs" />
                  <LottieLoader variant="scan" size="xs" />
                </div>
              </div>
            </Panel>

            <Panel className="flex flex-col gap-4 xl:col-span-6">
              <div className="flex items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
                <div>
                  <h2 className="m-0 text-[15px] font-bold tracking-[-0.02em]">Forms, Alerts &amp; Diff Review</h2>
                  <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-muted)]">
                    Accessible ARIA fields, crisp zinc borders, and semantic diff rendering.
                  </p>
                </div>
                <SegmentedSwitch
                  value={scopeSwitch}
                  onChange={setScopeSwitch}
                  items={[
                    { id: "full", label: "Full Repo" },
                    { id: "diff", label: "PR Diff" },
                  ]}
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <TextField label="Target Repository" value={repoName} onChange={(e) => setRepoName(e.target.value)} />
                <PasswordField label="Webhook Signing Secret" value={tokenInput} onChange={(e) => setTokenInput(e.target.value)} />
                <SelectField label="Primary Scanner" value={engineSelect} onChange={(e) => setEngineSelect(e.target.value)}>
                  <option value="semgrep">Semgrep (SAST)</option>
                  <option value="trivy">Trivy (SCA &amp; Container)</option>
                  <option value="gitleaks">Gitleaks (Secrets)</option>
                </SelectField>
                <div className="flex flex-col justify-end gap-2 pb-1">
                  <Checkbox
                    checked={autofixCheck}
                    onChange={setAutofixCheck}
                    label="Open AutoFix PR for Critical"
                  />
                  <label className="inline-flex cursor-pointer items-center gap-2.5 text-[12.5px] font-medium text-[var(--text-primary)]">
                    <Switch
                      checked={epssSwitch}
                      onChange={setEpssSwitch}
                      ariaLabel="Prioritize EPSS greater than 0.25"
                    />
                    <span>Prioritize EPSS &gt; 0.25</span>
                  </label>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <AlertBanner tone="error" title="CISA KEV Exploit">
                  1 dependency matches an actively exploited CVE.
                </AlertBanner>
                <AlertBanner tone="success" title="SHA-256 Chain Verified">
                  Audit ledger passed cryptographic check.
                </AlertBanner>
              </div>

              <UnifiedDiffViewer diff={SAMPLE_DIFF} fileName="backend/app/services/query.py" />
            </Panel>
          </div>
        )}

        {/* Section 2: Graphs & Telemetry */}
        {(sectionTab === "all" || sectionTab === "charts") && (
          <>
            <ScanTimelineBar scan={SAMPLE_LIVE_SCAN} />

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <ChartFrame
                calibrated
                title="Findings by Commit Run"
                headline={27}
                delta="6 commits"
                deltaTone="low"
                controls={
                  <SegmentedSwitch
                    value={chartMode}
                    onChange={(next) => setChartMode(next === "bar" ? "bar" : "area")}
                    items={[
                      { id: "area", label: "Area" },
                      { id: "bar", label: "Bar" },
                    ]}
                  />
                }
                tiles={[
                  { label: "Critical & High", value: 12, color: "var(--sev-crit-bar)" },
                  { label: "Medium", value: 9, color: "var(--sev-med-bar)" },
                  { label: "Low & Info", value: 6, color: "var(--sev-low-bar)" },
                ]}
              >
                <TrendAreaChart
                  mode={chartMode}
                  categories={["#8a12", "#b341", "#c902", "#d772", "#e19a", "#f409"]}
                  series={[
                    { name: "Critical", data: [5, 4, 6, 3, 2, 4] },
                    { name: "High", data: [9, 8, 10, 7, 6, 8] },
                    { name: "Medium", data: [11, 10, 9, 8, 9, 9] },
                  ]}
                />
              </ChartFrame>

              <ChartFrame title="Open Exposure Distribution" headline={27} delta="4 Critical" deltaTone="critical">
                <DonutDistributionChart
                  headline={27}
                  centerLabel="Canonical"
                  segments={[
                    { key: "crit", label: "Critical", value: 4, color: "var(--sev-crit-bar)" },
                    { key: "high", label: "High", value: 8, color: "var(--sev-high-bar)" },
                    { key: "med", label: "Medium", value: 9, color: "var(--sev-med-bar)" },
                    { key: "low", label: "Low & Info", value: 6, color: "var(--sev-low-bar)" },
                  ]}
                />
              </ChartFrame>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
              <ChartFrame title="Scan Pipeline Funnel" headline={48} delta="64% deduped" deltaTone="success">
                <PipelineFunnelChart
                  stages={[
                    { key: "raw", label: "Raw Signals", value: 48, percent: 100, color: "var(--chart-1)" },
                    { key: "dedup", label: "Canonical", value: 27, percent: 56, color: "var(--chart-3)" },
                    { key: "high", label: "High+", value: 12, percent: 25, color: "var(--sev-high-bar)" },
                    { key: "kev", label: "Active KEV", value: 2, percent: 4, color: "var(--sev-crit-bar)" },
                  ]}
                />
              </ChartFrame>

              <ChartFrame title="Exposure Share Gauge" headline="44%" delta="High+ Share" deltaTone="high">
                <HalfGaugeChart
                  centerValue="44%"
                  centerLabel="High & Critical"
                  slices={[
                    { label: "Critical", value: 4, color: "var(--sev-crit-bar)" },
                    { label: "High", value: 8, color: "var(--sev-high-bar)" },
                    { label: "Medium", value: 9, color: "var(--sev-med-bar)" },
                    { label: "Low", value: 6, color: "var(--sev-low-bar)" },
                  ]}
                />
              </ChartFrame>

              <ChartFrame title="Project Risk Stack" headline="3 Repos">
                <StackedSeverityBarChart
                  height={210}
                  categories={["api-gateway", "veritas-core", "billing-worker"]}
                  series={[
                    { name: "Critical", data: [2, 1, 1] },
                    { name: "High", data: [4, 3, 1] },
                    { name: "Medium", data: [3, 4, 2] },
                  ]}
                />
              </ChartFrame>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <RiskMatrixChart
                findings={SAMPLE_FINDINGS}
                selectedCell={matrixCell}
                onSelectCell={setMatrixCell}
              />

              <ComplianceScoreCard
                framework={{
                  name: "OWASP Top 10 (2021)",
                  readiness_score: 88,
                  verdict: "Strong Posture · 2 Controls Need Review",
                  pass_count: 8,
                  warn_count: 1,
                  fail_count: 1,
                  total_controls: 10,
                  controls: [],
                }}
              />
            </div>
          </>
        )}

        {/* Section 3: Navigation Rail, Theme Cards & DataTable */}
        {(sectionTab === "all" || sectionTab === "nav") && (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-[360px_minmax(0,1fr)]">
            <Panel className="flex flex-col gap-4">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h2 className="m-0 text-[14.5px] font-bold tracking-[-0.02em]">Left Nav &amp; Settings Playground</h2>
                  <p className="m-0 mt-0.5 text-[12px] text-[var(--text-muted)]">
                    Test Hover expand, Fixed docked, or Manual open/close live.
                  </p>
                </div>
              </div>

              <SegmentedSwitch
                ariaLabel="Preview nav mode"
                value={demoNavMode}
                onChange={(next) => {
                  const m = next as NavSidebarMode;
                  setDemoNavMode(m);
                  if (m !== "hover") setDemoHoverExpanded(false);
                }}
                items={[
                  { id: "hover", label: "Hover" },
                  { id: "fixed", label: "Fixed" },
                  { id: "manual", label: "Manual" },
                ]}
              />

              {(() => {
                const isRail =
                  demoNavMode === "fixed"
                    ? false
                    : demoNavMode === "hover"
                      ? !demoHoverExpanded
                      : demoManualCollapsed;
                const isFloating = demoNavMode === "hover" && demoHoverExpanded;
                return (
                  <div className="relative flex h-[218px] overflow-hidden rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]">
                    <div
                      className={
                        demoNavMode === "hover"
                          ? "relative h-full w-[54px] shrink-0"
                          : isRail
                            ? "h-full w-[54px] shrink-0"
                            : "h-full w-[190px] shrink-0"
                      }
                    >
                      <aside
                        onMouseEnter={() => {
                          if (demoNavMode === "hover") setDemoHoverExpanded(true);
                        }}
                        onMouseLeave={() => {
                          if (demoNavMode === "hover") setDemoHoverExpanded(false);
                        }}
                        className={`v-sidebar-rail flex h-full flex-col justify-between border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] p-2 ${
                          isFloating ? "absolute inset-y-0 left-0 z-20 w-[190px] shadow-[var(--shadow-float)]" : isRail ? "w-[54px]" : "w-[190px]"
                        }`}
                      >
                        <div className="flex flex-col gap-1">
                          <div className={`flex items-center pb-2 ${isRail ? "justify-center" : "justify-between px-1"}`}>
                            <span className="flex items-center gap-1.5 text-[12px] font-bold tracking-[0.12em] uppercase">
                              <BrandPrismMark size={18} />
                              {!isRail ? <span>VERITAS</span> : null}
                            </span>
                            {!isRail ? (
                              <button
                                type="button"
                                onClick={() => {
                                  if (demoNavMode === "manual") setDemoManualCollapsed((c) => !c);
                                  else if (demoNavMode === "hover") setDemoNavMode("fixed");
                                  else {
                                    setDemoNavMode("manual");
                                    setDemoManualCollapsed(true);
                                  }
                                }}
                                title={demoNavMode === "manual" ? "Collapse" : demoNavMode === "hover" ? "Pin Fixed" : "Switch to Manual"}
                                className="flex size-6 cursor-pointer items-center justify-center rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                              >
                                {demoNavMode === "hover" ? (
                                  <RiPushpinLine className="size-3.5" aria-hidden="true" />
                                ) : demoNavMode === "fixed" ? (
                                  <RiUnpinLine className="size-3.5" aria-hidden="true" />
                                ) : (
                                  <RiSideBarLine className="size-3.5" aria-hidden="true" />
                                )}
                              </button>
                            ) : demoNavMode === "manual" ? (
                              <button
                                type="button"
                                onClick={() => setDemoManualCollapsed(false)}
                                title="Open manually"
                                className="mt-1 flex size-6 cursor-pointer items-center justify-center rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                              >
                                <RiSideBarLine className="size-3.5" aria-hidden="true" />
                              </button>
                            ) : null}
                          </div>

                          <div className={`v-nav-active flex h-8 items-center rounded-[5px] border text-[12.5px] font-semibold ${isRail ? "justify-center px-0" : "gap-2 px-2"}`}>
                            <RiHomeLine className="size-3.5 shrink-0" aria-hidden="true" />
                            {!isRail ? <span>Overview</span> : null}
                          </div>
                          <div className={`flex h-8 items-center rounded-[5px] text-[12.5px] font-medium text-[var(--text-secondary)] ${isRail ? "justify-center px-0" : "justify-between px-2"}`}>
                            <span className="flex items-center gap-2">
                              <RiFolderShield2Line className="size-3.5 shrink-0" aria-hidden="true" />
                              {!isRail ? <span>Projects</span> : null}
                            </span>
                            {!isRail ? <Badge size="sm" mono>4</Badge> : null}
                          </div>
                          <div className={`flex h-8 items-center rounded-[5px] text-[12.5px] font-medium text-[var(--text-secondary)] ${isRail ? "justify-center px-0" : "gap-2 px-2"}`}>
                            <RiSettings4Line className="size-3.5 shrink-0" aria-hidden="true" />
                            {!isRail ? <span>Settings</span> : null}
                          </div>
                        </div>

                        {!isRail ? (
                          <div className="rounded-[5px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                            Mode: {demoNavMode.toUpperCase()}
                          </div>
                        ) : null}
                      </aside>
                    </div>

                    <div className="flex flex-1 flex-col justify-between p-3 text-[12px]">
                      <div className="flex flex-col gap-1">
                        <span className="font-mono text-[10.5px] font-semibold text-[var(--accent)] uppercase">
                          {demoNavMode === "hover"
                            ? "Hover left rail to expand"
                            : demoNavMode === "fixed"
                              ? "Locked open side-by-side"
                              : demoManualCollapsed
                                ? "Manual rail collapsed"
                                : "Manual rail open"}
                        </span>
                        <span className="text-[var(--text-muted)]">
                          {demoNavMode === "manual"
                            ? "Use top toggle button to open or close explicitly."
                            : "Workspace tables stay steady without reflow."}
                        </span>
                      </div>

                      <div className="flex flex-col gap-2 border-t border-[var(--border-subtle)] pt-2.5">
                        <label className="flex cursor-pointer items-center justify-between gap-2 text-[12px] font-medium">
                          <span>Compact Density</span>
                          <Switch
                            checked={demoCompact}
                            ariaLabel="Toggle compact density"
                            onChange={(next) => {
                              setDemoCompact(next);
                              writePreferences({ ...readPreferences(), density: next ? "compact" : "comfortable" });
                            }}
                          />
                        </label>
                        <label className="flex cursor-pointer items-center justify-between gap-2 text-[12px] font-medium">
                          <span>Reduced Motion</span>
                          <Switch
                            checked={demoReducedMotion}
                            ariaLabel="Toggle reduced motion"
                            onChange={(next) => {
                              setDemoReducedMotion(next);
                              writePreferences({ ...readPreferences(), motion: next ? "reduced" : "full" });
                            }}
                          />
                        </label>
                      </div>
                    </div>
                  </div>
                );
              })()}

              <div className="flex flex-wrap gap-2">
                <Button variant="secondary" size="sm" onClick={() => setDiffModalOpen(true)}>
                  Diff Modal
                </Button>
                <ActionMenu
                  trigger={
                    <Button variant="outline" size="sm" leadingIcon={RiShieldKeyholeLine}>
                      Action Menu
                    </Button>
                  }
                  items={[
                    { id: "inspect", label: "Inspect Finding", icon: RiBugLine },
                    { id: "pr", label: "Open AutoFix PR", icon: RiGithubFill },
                    { type: "separator", id: "sep" },
                    { id: "suppress", label: "Request Suppression", tone: "danger", icon: RiDeleteBinLine },
                  ]}
                  onAction={(id) => toast.push(`Menu action dispatched: ${id}`, "info")}
                />
              </div>

              <ThemeToggle appearance="cards" />
            </Panel>

            <DataTableCard
              kicker="Canonical Security Queue"
              title={`${visibleFindings.length} findings across 5 scanners`}
              controls={<SearchField value={search} onChange={setSearch} placeholder="Filter findings…" />}
            >
              <table className="v-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding &amp; File</th>
                    <th>Engine</th>
                    <th>Risk</th>
                    <th className="text-right">Remediation</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleFindings.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td>
                        <div className="font-semibold text-[var(--text-primary)]">{f.title}</div>
                        <div className="font-mono text-[11.5px] text-[var(--text-muted)]">
                          {f.file_path}:{f.line_start}
                        </div>
                      </td>
                      <td>
                        <Badge size="sm" mono>
                          {f.engine}
                        </Badge>
                      </td>
                      <td className="font-mono font-bold tabular-nums">{f.risk_score.toFixed(1)}</td>
                      <td className="text-right">
                        <Button variant="secondary" size="xs" onClick={() => setDiffModalOpen(true)}>
                          Preview Fix
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableCard>
          </div>
        )}
      </main>

      {/* Diff Review Modal */}
      <Modal
        open={diffModalOpen}
        onOpenChange={setDiffModalOpen}
        title="Unified Remediation Diff Preview"
        subtitle="backend/app/services/query.py · CWE-89"
        badge={<AiBadge>veritas-autofix[bot] · 94% Confidence</AiBadge>}
        size="lg"
        footer={
          <>
            <Button variant="secondary" onClick={() => setDiffModalOpen(false)}>
              Close
            </Button>
            <Button
              variant="success"
              leadingIcon={RiGithubFill}
              onClick={() => {
                setDiffModalOpen(false);
                toast.push("Simulated PR opened via veritas-autofix[bot]", "success");
              }}
            >
              Open AutoFix PR
            </Button>
          </>
        }
      >
        <UnifiedDiffViewer diff={SAMPLE_DIFF} fileName="backend/app/services/query.py" />
      </Modal>

      {/* Active IPS Quarantine Confirmation */}
      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title="Quarantine IP Address?"
        description="This blocks all incoming requests from the selected IP for 60 minutes via Active IPS."
        confirmLabel="Quarantine Now"
        onConfirm={() => {
          setConfirmOpen(false);
          toast.push("IP quarantined cleanly via React Aria dialog", "success");
        }}
      />

      {/* Interactive Command Palette */}
      <Modal
        open={cmdOpen}
        onOpenChange={setCmdOpen}
        title="Command Palette"
        subtitle="Quick UI system actions and polarity switching"
        badge={<Kbd>ESC</Kbd>}
        size="md"
      >
        <div className="flex flex-col gap-3">
          <SearchField
            value={cmdQuery}
            onChange={setCmdQuery}
            placeholder="Type a command or theme mode…"
          />
          <div className="flex flex-col gap-1 rounded-[7px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-1.5">
            {commandActions.length === 0 ? (
              <div className="px-3 py-5 text-center text-[12.5px] text-[var(--text-muted)]">
                No matching commands
              </div>
            ) : (
              commandActions.map((cmd) => (
                <button
                  key={cmd.id}
                  type="button"
                  onClick={() => {
                    setCmdOpen(false);
                    cmd.run();
                  }}
                  className="flex w-full cursor-pointer items-center justify-between rounded-[5px] px-3 py-2 text-left text-[13px] font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-surface)]"
                >
                  <span>{cmd.label}</span>
                  <Kbd>{cmd.shortcut}</Kbd>
                </button>
              ))
            )}
          </div>
        </div>
      </Modal>
    </div>
  );
}
