import { useEffect, useMemo, useState } from "react";
import { RiDownloadLine, RiFileCodeLine, RiShieldCheckLine, RiStackLine } from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  DataTableCard,
  EmptyState,
  KpiGrid,
  PageLoader,
  SearchField,
  SelectField,
  type BadgeTone,
  type KpiItem,
} from "@/design-system";
import { api } from "@/lib/api";

type SbomComponent = {
  name: string;
  version: string;
  purl: string;
  licenses: string[];
  risk?: string;
  risk_level?: string;
};

type SbomPayload = {
  scan_id: string;
  project_id: string;
  spec_version: string;
  component_count: number;
  policy_violations_count: number;
  license_summary: Record<string, number>;
  components: SbomComponent[];
  created_at?: string | null;
};

function licenseBadge(riskRaw?: string): { label: string; tone: BadgeTone } {
  const r = (riskRaw || "").toLowerCase();
  if (r === "strong_copyleft" || r === "restricted" || r === "critical" || r === "high") {
    return { label: "Strong Copyleft", tone: "critical" };
  }
  if (r === "weak_copyleft" || r === "medium") {
    return { label: "Weak Copyleft", tone: "medium" };
  }
  if (r === "permissive" || r === "low" || r === "safe") {
    return { label: "Permissive", tone: "success" };
  }
  return { label: "Unknown License", tone: "neutral" };
}

export function ScanSbomTab({ projectId, scanId }: { projectId: string; scanId: string }) {
  const [data, setData] = useState<SbomPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api<SbomPayload>(`/workspace/projects/${projectId}/scans/${scanId}/sbom`)
      .then((res) => {
        if (!cancelled) setData(res);
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message || "SBOM inventory unavailable for this scan.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [projectId, scanId]);

  const filteredComponents = useMemo(() => {
    const comps = data?.components || [];
    const q = query.trim().toLowerCase();
    return comps.filter((c) => {
      const risk = (c.risk || c.risk_level || "unknown").toLowerCase();
      if (riskFilter !== "all" && risk !== riskFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.purl.toLowerCase().includes(q) ||
        c.licenses.join(",").toLowerCase().includes(q)
      );
    });
  }, [data?.components, query, riskFilter]);

  if (loading) {
    return <PageLoader label="Loading CycloneDX SBOM & license inventory…" />;
  }

  if (error || !data) {
    return (
      <AlertBanner tone="info" title="SBOM not generated for this run">
        {error || "Run with Trivy / OSV supply chain engines enabled to generate a CycloneDX SBOM."}
      </AlertBanner>
    );
  }

  const lic = data.license_summary || {};
  const kpis: KpiItem[] = [
    {
      label: "Components",
      value: data.component_count,
      icon: RiStackLine,
      delta: data.spec_version || "CycloneDX",
      deltaTone: "low",
    },
    {
      label: "Permissive Licenses",
      value: lic.permissive ?? 0,
      icon: RiShieldCheckLine,
      deltaTone: "success",
    },
    {
      label: "Copyleft Packages",
      value: (lic.strong_copyleft ?? 0) + (lic.weak_copyleft ?? 0),
      icon: RiFileCodeLine,
      delta: `${lic.strong_copyleft ?? 0} strong`,
      deltaTone: (lic.strong_copyleft ?? 0) > 0 ? "high" : "neutral",
    },
    {
      label: "Policy Violations",
      value: data.policy_violations_count,
      icon: RiShieldCheckLine,
      deltaTone: data.policy_violations_count > 0 ? "critical" : "success",
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <KpiGrid items={kpis} />

      <DataTableCard
        kicker="CycloneDX Inventory"
        title={`${filteredComponents.length} software packages`}
        controls={
          <div className="flex flex-wrap items-center gap-2">
            <SearchField
              value={query}
              onChange={setQuery}
              placeholder="Filter package or license…"
              className="w-56"
            />
            <SelectField
              aria-label="Filter by license risk"
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              className="h-9 text-[12.5px]"
            >
              <option value="all">All licenses</option>
              <option value="strong_copyleft">Strong copyleft</option>
              <option value="weak_copyleft">Weak copyleft</option>
              <option value="permissive">Permissive</option>
              <option value="unknown">Unknown</option>
            </SelectField>
            <a
              href={`/workspace/projects/${projectId}/scans/${scanId}/sbom/download`}
              className="ss-btn ss-btn--primary ss-btn--sm inline-flex items-center gap-1.5 no-underline"
            >
              <RiDownloadLine className="size-3.5" aria-hidden="true" />
              Download CycloneDX JSON
            </a>
          </div>
        }
      >
        {filteredComponents.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={RiStackLine}
              title="No matching packages"
              description="Try clearing the package search or license risk filter."
            />
          </div>
        ) : (
          <table className="v-table">
            <thead>
              <tr>
                <th>Package</th>
                <th>Version</th>
                <th className="hidden lg:table-cell">Package URL (PURL)</th>
                <th>Licenses</th>
                <th>License Risk</th>
              </tr>
            </thead>
            <tbody>
              {filteredComponents.slice(0, 200).map((comp) => {
                const badge = licenseBadge(comp.risk || comp.risk_level);
                return (
                  <tr key={`${comp.purl}-${comp.version}`}>
                    <td className="font-semibold text-[var(--text-primary)]">{comp.name}</td>
                    <td className="font-mono text-[12.5px] font-semibold text-[var(--text-accent)]">
                      {comp.version || "—"}
                    </td>
                    <td className="hidden lg:table-cell max-w-[320px] truncate font-mono text-[11.5px] text-[var(--text-muted)]">
                      {comp.purl}
                    </td>
                    <td className="font-mono text-[12px] text-[var(--text-secondary)]">
                      {comp.licenses?.length ? comp.licenses.join(", ") : "Unknown"}
                    </td>
                    <td>
                      <Badge size="sm" tone={badge.tone}>
                        {badge.label}
                      </Badge>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </DataTableCard>
    </div>
  );
}
