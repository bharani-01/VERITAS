import { RiCloseLine, RiFireLine, RiRestartLine, RiShieldFlashLine } from "@remixicon/react";
import { Badge, Button, SearchField, SelectField } from "@/design-system";
import { cx } from "@/utils/cx";

export type FindingSortKey =
  | "risk_desc"
  | "risk_asc"
  | "priority_desc"
  | "severity_desc"
  | "severity_asc"
  | "epss_desc"
  | "title_asc"
  | "title_desc"
  | "engine_asc";

export type FindingGroupKey = "none" | "severity" | "category" | "status";

export type ThreatIntelFilter = "all" | "kev" | "high_epss" | "multi_engine" | "license";

type Props = {
  searchQuery: string;
  onSearchChange: (q: string) => void;
  sortBy: FindingSortKey;
  onSortChange: (sort: FindingSortKey) => void;
  groupBy: FindingGroupKey;
  onGroupChange: (group: FindingGroupKey) => void;
  severityFilter: string;
  onSeverityFilterChange: (sev: string) => void;
  threatFilter: ThreatIntelFilter;
  onThreatFilterChange: (filter: ThreatIntelFilter) => void;
  totalCount: number;
  filteredCount: number;
  onResetFilters: () => void;
  hasActiveFilters: boolean;
};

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
}: Props) {
  return (
    <div className="flex flex-col gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <SearchField
          value={searchQuery}
          onChange={onSearchChange}
          placeholder="Search rule, CVE, file path, layer…"
          className="w-full sm:max-w-[300px]"
        />

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5">
            <span className="text-[12px] font-semibold text-[var(--text-muted)]">Sort</span>
            <SelectField
              aria-label="Sort findings"
              value={sortBy}
              onChange={(e) => onSortChange(e.target.value as FindingSortKey)}
              className="h-8 text-[12.5px]"
            >
              <option value="priority_desc">Effective Priority</option>
              <option value="risk_desc">Risk Score (High → Low)</option>
              <option value="risk_asc">Risk Score (Low → High)</option>
              <option value="severity_desc">Severity (Critical → Info)</option>
              <option value="severity_asc">Severity (Info → Critical)</option>
              <option value="epss_desc">Exploitability (EPSS)</option>
              <option value="title_asc">Title (A → Z)</option>
              <option value="title_desc">Title (Z → A)</option>
              <option value="engine_asc">Security Layer</option>
            </SelectField>
          </div>

          <div className="flex items-center gap-1.5">
            <span className="text-[12px] font-semibold text-[var(--text-muted)]">Group</span>
            <SelectField
              aria-label="Group findings"
              value={groupBy}
              onChange={(e) => onGroupChange(e.target.value as FindingGroupKey)}
              className="h-8 text-[12.5px]"
            >
              <option value="none">Flat list</option>
              <option value="severity">By Severity</option>
              <option value="category">By Layer</option>
              <option value="status">By Status</option>
            </SelectField>
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: "all", label: "All threats" },
            { id: "kev", label: "CISA KEV", icon: RiFireLine },
            { id: "high_epss", label: "EPSS ≥ 10%", icon: RiShieldFlashLine },
            { id: "multi_engine", label: "Correlated (2+)" },
            { id: "license", label: "License risk" },
          ].map((pill) => {
            const active = threatFilter === pill.id;
            const Icon = pill.icon;
            return (
              <button
                key={pill.id}
                type="button"
                aria-pressed={active}
                onClick={() =>
                  onThreatFilterChange(active && pill.id !== "all" ? "all" : (pill.id as ThreatIntelFilter))
                }
                className={cx(
                  "inline-flex h-7 cursor-pointer items-center gap-1 rounded-[5px] border px-2.5 text-[12px] font-semibold transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                  active
                    ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                    : "border-[var(--border-control)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]",
                )}
              >
                {Icon ? <Icon className="size-3.5" aria-hidden="true" /> : null}
                <span>{pill.label}</span>
              </button>
            );
          })}

          {severityFilter !== "all" ? (
            <button
              type="button"
              onClick={() => onSeverityFilterChange("all")}
              className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[5px] border border-[var(--sev-high-border)] bg-[var(--sev-high-bg)] px-2 text-[11.5px] font-semibold text-[var(--sev-high-ink)]"
            >
              <span className="capitalize">Severity: {severityFilter}</span>
              <RiCloseLine className="size-3.5" aria-hidden="true" />
            </button>
          ) : null}
        </div>

        <div className="flex items-center gap-2">
          <Badge tone="neutral" mono size="sm">
            {filteredCount} / {totalCount}
          </Badge>
          {hasActiveFilters ? (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              leadingIcon={RiRestartLine}
              onClick={onResetFilters}
            >
              Reset
            </Button>
          ) : null}
        </div>
      </div>
    </div>
  );
}
