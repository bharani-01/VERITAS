import React, { useEffect, useMemo, useState } from "react";
import { RiDownloadLine } from "@remixicon/react";
import type { LicenseRiskTier, ScanSbomResponse } from "../../types/phase6a";
import { BuiButton } from "../boardui/Button";
import { Chip, type ChipColor } from "../boardui/Chip";
import { BuiSearchPill, BuiTableCard } from "../boardui/MarketingWidgets";

interface ScanSbomTabProps {
  projectId: string | number;
  scanId: string | number;
}

const TIER_BADGES: Record<LicenseRiskTier, { label: string; color: ChipColor }> = {
  permissive: { label: "Permissive", color: "lime" },
  weak_copyleft: { label: "Weak Copyleft", color: "yellow" },
  restricted_copyleft: { label: "Restricted Copyleft · Violation", color: "rose" },
  unknown: { label: "Unknown / Unmapped", color: "neutral" },
};

export const ScanSbomTab: React.FC<ScanSbomTabProps> = ({
  projectId,
  scanId,
}) => {
  const [sbom, setSbom] = useState<ScanSbomResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [tierFilter, setTierFilter] = useState<string>("all");

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    fetch(`/workspace/projects/${projectId}/scans/${scanId}/sbom`, {
      credentials: "include",
    })
      .then(async (res) => {
        if (!res.ok) {
          const errBody = await res.json().catch(() => ({}));
          throw new Error(errBody.detail || `Failed to load SBOM (${res.status})`);
        }
        return res.json() as Promise<ScanSbomResponse>;
      })
      .then((data) => {
        if (!cancelled) {
          setSbom(data);
        }
      })
      .catch((err: Error) => {
        if (!cancelled) {
          setError(err.message);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [projectId, scanId]);

  const filteredComponents = useMemo(() => {
    if (!sbom) return [];
    const q = searchQuery.trim().toLowerCase();
    return sbom.components.filter((comp) => {
      if (tierFilter !== "all" && comp.risk_tier !== tierFilter) {
        return false;
      }
      if (!q) return true;
      return (
        comp.name.toLowerCase().includes(q) ||
        comp.version.toLowerCase().includes(q) ||
        comp.purl.toLowerCase().includes(q) ||
        comp.licenses.some((lic) => lic.toLowerCase().includes(q))
      );
    });
  }, [sbom, searchQuery, tierFilter]);

  const handleDownloadCycloneDx = () => {
    window.location.href = `/workspace/projects/${projectId}/scans/${scanId}/sbom/download`;
  };

  if (loading) {
    return (
      <div className="rounded-2xl border border-border-table bg-background-secondary-default p-8 text-center text-body-regular text-text-secondary">
        Loading CycloneDX 1.5 Software Bill of Materials...
      </div>
    );
  }

  if (error || !sbom) {
    return (
      <div className="rounded-2xl border border-border-table bg-status-rose-background p-6 text-body-medium text-status-rose-text">
        {error || "No SBOM artifact available for this scan."}
      </div>
    );
  }

  const summaryCards = [
    {
      title: "Total Components",
      value: sbom.component_count,
      subtitle: sbom.spec_version,
      accentClass: "border-t-accent-500",
    },
    {
      title: "Permissive",
      value: sbom.license_summary.permissive ?? 0,
      subtitle: "MIT, Apache-2.0, BSD, ISC",
      accentClass: "border-t-lime-500",
    },
    {
      title: "Weak Copyleft",
      value: sbom.license_summary.weak_copyleft ?? 0,
      subtitle: "LGPL, MPL-2.0, EPL",
      accentClass: "border-t-amber-500",
    },
    {
      title: "Restricted / Policy Violations",
      value: sbom.policy_violations_count,
      subtitle: "GPL, AGPL, SSPL",
      accentClass: sbom.policy_violations_count > 0 ? "border-t-rose-500" : "border-t-neutral-400",
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {summaryCards.map((card) => (
          <div
            key={card.title}
            className={`flex flex-col justify-between rounded-2xl bg-background-secondary-default p-4 border-t-2 ${card.accentClass}`}
          >
            <div className="text-caption-1-medium text-text-secondary">{card.title}</div>
            <div className="my-1 text-title-1-medium text-text-primary tabular-nums">{card.value}</div>
            <div className="text-caption-1-regular text-text-tertiary">{card.subtitle}</div>
          </div>
        ))}
      </div>

      <BuiTableCard
        kicker="Software Bill of Materials"
        totalLabel={`${filteredComponents.length} of ${sbom.component_count} packages`}
        controls={
          <>
            <BuiSearchPill
              value={searchQuery}
              onChange={setSearchQuery}
              placeholder="Package, PURL, or SPDX license…"
              className="min-w-[220px]"
            />
            <select
              value={tierFilter}
              onChange={(e) => setTierFilter(e.target.value)}
              aria-label="Filter license policy tier"
              className="h-9 rounded-full border border-border-button-default bg-background-primary-default px-3 text-body-medium text-text-primary outline-none focus:border-border-focus-ring"
            >
              <option value="all">All Policy Tiers</option>
              <option value="restricted_copyleft">Restricted Copyleft</option>
              <option value="weak_copyleft">Weak Copyleft</option>
              <option value="permissive">Permissive</option>
              <option value="unknown">Unknown</option>
            </select>
            <BuiButton
              type="button"
              variant="primary"
              size="small"
              leadingIcon={RiDownloadLine}
              onClick={handleDownloadCycloneDx}
            >
              CycloneDX (.cdx.json)
            </BuiButton>
          </>
        }
      >
        <table className="bui-table">
          <thead>
            <tr>
              <th>Package</th>
              <th>Version</th>
              <th>Ecosystem / PURL</th>
              <th>License</th>
              <th>Policy Status</th>
            </tr>
          </thead>
          <tbody>
            {filteredComponents.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-6 text-center text-body-regular text-text-tertiary">
                  No components match the current filter.
                </td>
              </tr>
            ) : (
              filteredComponents.map((comp) => {
                const badge = TIER_BADGES[comp.risk_tier] || TIER_BADGES.unknown;
                return (
                  <tr key={comp.purl}>
                    <td className="font-medium text-text-primary">{comp.name}</td>
                    <td className="font-mono font-semibold text-accent-500">{comp.version}</td>
                    <td className="font-mono text-caption-1-regular text-text-tertiary">{comp.purl}</td>
                    <td className="font-mono text-caption-1-regular text-text-secondary">
                      {comp.licenses.join(", ")}
                    </td>
                    <td>
                      <Chip variant="caption" color={badge.color}>
                        {badge.label}
                      </Chip>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </BuiTableCard>
    </div>
  );
};
