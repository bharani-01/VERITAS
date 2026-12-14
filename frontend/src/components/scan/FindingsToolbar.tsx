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
  "h-8 rounded-full border border-border-button-default bg-background-primary-default px-3 text-caption-1-medium text-text-primary outline-none transition-colors hover:border-border-button-hover focus:border-border-focus-ring cursor-pointer";
const ACTIVE_SELECT_CLS =
  "h-8 rounded-full border border-accent-500 bg-status-blue-background px-3 text-caption-1-semibold text-status-blue-text outline-none cursor-pointer";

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
    <div className="flex flex-col gap-2.5 border-b border-separator-border px-3.5 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-col">
          <span className="text-caption-1-medium text-text-tertiary">Security findings</span>
          <span className="text-body-medium text-text-primary">
            Showing <strong className="tabular-nums">{filteredCount}</strong> of{" "}
            <strong className="tabular-nums">{totalCount}</strong>
          </span>
        </div>

        <div className="flex flex-1 flex-wrap items-center justify-end gap-2">
          <BuiSearchPill
            value={searchQuery}
            onChange={onSearchChange}
            placeholder="Search title, file, CVE, or rule ID…"
            className="h-8 min-w-[200px] flex-1 sm:max-w-[300px]"
          />

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => onSeverityFilterChange(e.target.value)}
            className={severityFilter !== "all" ? ACTIVE_SELECT_CLS : SELECT_CLS}
          >
            <option value="all">Severity: All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <select
            aria-label="Filter by threat signal"
            value={threatFilter}
            onChange={(e) => onThreatFilterChange(e.target.value as ThreatFilter)}
            className={threatFilter !== "all" ? ACTIVE_SELECT_CLS : SELECT_CLS}
          >
            <option value="all">Threat: All</option>
            <option value="kev">Actively Exploited (KEV)</option>
            <option value="high_epss">High EPSS (&gt;10%)</option>
            <option value="multi_engine">Cross-Layer Confirmed (2+)</option>
            <option value="license">License Risks</option>
          </select>

          <select
            aria-label="Group findings by"
            value={groupBy}
            onChange={(e) => onGroupChange(e.target.value as GroupByOption)}
            className={groupBy !== "none" ? ACTIVE_SELECT_CLS : SELECT_CLS}
          >
            <option value="none">Group: None</option>
            <option value="severity">Group: Severity</option>
            <option value="vuln_family">Group: Category</option>
            <option value="engine">Group: Analysis Layer</option>
            <option value="status">Group: Status</option>
            <option value="exploitability">Group: Threat Level</option>
          </select>

          <select
            aria-label="Sort findings by"
            value={sortBy}
            onChange={(e) => onSortChange(e.target.value as SortOption)}
            className={SELECT_CLS}
          >
            <option value="risk_desc">Sort: Risk (High → Low)</option>
            <option value="risk_asc">Sort: Risk (Low → High)</option>
            <option value="priority_desc">Sort: Priority Score</option>
            <option value="severity_desc">Sort: Severity (High → Low)</option>
            <option value="severity_asc">Sort: Severity (Low → High)</option>
            <option value="epss_desc">Sort: EPSS Probability</option>
            <option value="title_asc">Sort: Title (A → Z)</option>
            <option value="title_desc">Sort: Title (Z → A)</option>
            <option value="engine_asc">Sort: Analysis Layer</option>
            <option value="sla_asc">Sort: SLA Due Date</option>
          </select>

          {hasActiveFilters ? (
            <BuiButton type="button" variant="ghost" size="xs" onClick={onResetFilters}>
              Reset
            </BuiButton>
          ) : null}
        </div>
      </div>
    </div>
  );
}
