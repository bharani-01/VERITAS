import { BuiButton } from "../boardui/Button";
import { BuiSearchPill } from "../boardui/MarketingWidgets";

export type SortOption =
  | "risk_desc"
  | "risk_asc"
  | "priority_desc"
  | "severity_desc"
  | "severity_asc"
  | "epss_desc"
  | "title_asc"
  | "title_desc"
  | "engine_asc"
  | "sla_asc";

export type GroupByOption =
  | "none"
  | "severity"
  | "vuln_family"
  | "engine"
  | "status"
  | "exploitability";

export type ThreatFilter = "all" | "kev" | "high_epss" | "multi_engine" | "license";

interface FindingsToolbarProps {
  searchQuery: string;
  onSearchChange: (q: string) => void;
  sortBy: SortOption;
  onSortChange: (sort: SortOption) => void;
  groupBy: GroupByOption;
  onGroupChange: (group: GroupByOption) => void;
  severityFilter: string;
  onSeverityFilterChange: (sev: string) => void;
  threatFilter: ThreatFilter;
  onThreatFilterChange: (th: ThreatFilter) => void;
  totalCount: number;
  filteredCount: number;
  onResetFilters: () => void;
  hasActiveFilters: boolean;
}

const SELECT_CLS =
  "h-8 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 text-caption-1-medium text-text-primary outline-none transition-colors focus:border-border-focus-ring cursor-pointer";
const ACTIVE_SELECT_CLS =
  "h-8 rounded-lg border border-accent-500 bg-status-blue-background px-2.5 text-caption-1-semibold text-status-blue-text outline-none cursor-pointer";

export function FindingsToolbar({
  searchQuery,
  onSearchChange,
  sortBy,
  onSortChange,
  groupBy,
  onGroupChange,
  severityFilter,
  onSeverityFilterChange,
  threatFilter,
  onThreatFilterChange,
  totalCount,
  filteredCount,
  onResetFilters,
  hasActiveFilters,
}: FindingsToolbarProps) {
  return (
    <div className="mb-3 flex flex-col gap-2.5 border-b border-border-table pb-3">
      {/* Top row: Search input + Results summary */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <BuiSearchPill
          value={searchQuery}
          onChange={onSearchChange}
          placeholder="Search title, file, CVE, or rule ID…"
          className="flex-1 min-w-[220px] max-w-[380px]"
        />

        <div className="flex items-center gap-2.5 text-caption-1-medium">
          <span className="text-text-secondary">
            Showing <strong className="text-text-primary tabular-nums">{filteredCount}</strong> of{" "}
            <strong className="text-text-primary tabular-nums">{totalCount}</strong> findings
          </span>
          {hasActiveFilters ? (
            <BuiButton type="button" variant="ghost" size="xs" onClick={onResetFilters}>
              Reset filters
            </BuiButton>
          ) : null}
        </div>
      </div>

      {/* Controls row: Sort By, Group By, Threat, Severity */}
      <div className="flex flex-wrap items-center gap-2.5 text-caption-1-medium">
        <div className="flex items-center gap-1.5">
          <label className="text-text-secondary whitespace-nowrap">Sort by:</label>
          <select
            value={sortBy}
            onChange={(e) => onSortChange(e.target.value as SortOption)}
            className={SELECT_CLS}
          >
            <option value="risk_desc">Risk Score (High to Low)</option>
            <option value="risk_asc">Risk Score (Low to High)</option>
            <option value="priority_desc">Priority / Exploit Score (High to Low)</option>
            <option value="severity_desc">Severity (Critical to Info)</option>
            <option value="severity_asc">Severity (Info to Critical)</option>
            <option value="epss_desc">EPSS Score (Highest Exploitability)</option>
            <option value="title_asc">Title (A to Z)</option>
            <option value="title_desc">Title (Z to A)</option>
            <option value="engine_asc">Detection Engine (A to Z)</option>
            <option value="sla_asc">SLA Due Date (Urgent / Breached)</option>
          </select>
        </div>

        <div className="flex items-center gap-1.5">
          <label className="text-text-secondary whitespace-nowrap">Group by:</label>
          <select
            value={groupBy}
            onChange={(e) => onGroupChange(e.target.value as GroupByOption)}
            className={SELECT_CLS}
          >
            <option value="none">None (Flat list)</option>
            <option value="severity">Severity (Critical, High, Medium, Low)</option>
            <option value="vuln_family">Vulnerability Category (SAST, SCA, Secret)</option>
            <option value="engine">Detection Engine (Semgrep, Trivy, Gitleaks)</option>
            <option value="status">Finding Status (Open, Triaged, Fixed)</option>
            <option value="exploitability">Threat Level (KEV, High EPSS, Standard)</option>
          </select>
        </div>

        <div className="flex items-center gap-1.5">
          <label className="text-text-secondary whitespace-nowrap">Threat:</label>
          <select
            value={threatFilter}
            onChange={(e) => onThreatFilterChange(e.target.value as ThreatFilter)}
            className={threatFilter !== "all" ? ACTIVE_SELECT_CLS : SELECT_CLS}
          >
            <option value="all">All Findings</option>
            <option value="kev">Actively Exploited (KEV)</option>
            <option value="high_epss">High EPSS (&gt;10%)</option>
            <option value="multi_engine">Multi-Engine Confirmed (2+)</option>
            <option value="license">License Risks</option>
          </select>
        </div>

        <div className="flex items-center gap-1.5">
          <label className="text-text-secondary whitespace-nowrap">Severity:</label>
          <select
            value={severityFilter}
            onChange={(e) => onSeverityFilterChange(e.target.value)}
            className={severityFilter !== "all" ? ACTIVE_SELECT_CLS : SELECT_CLS}
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
        </div>
      </div>
    </div>
  );
}
