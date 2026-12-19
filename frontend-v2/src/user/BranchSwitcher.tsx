import { useEffect, useMemo, useRef, useState } from "react";
import { RiArrowDownSLine, RiCheckLine, RiGitBranchLine, RiSearchLine } from "@remixicon/react";
import { Badge, StatusDot } from "@/design-system";
import type { ProjectBranchInfo } from "@/lib/workspace";
import { cx } from "@/utils/cx";

type Props = {
  selectedBranch: string;
  branches: ProjectBranchInfo[];
  defaultBranch: string;
  totalScans?: number;
  loading?: boolean;
  onSelectBranch: (branch: string) => void;
};

function branchTone(status?: string | null): "green" | "yellow" | "rose" | "neutral" {
  const s = (status || "").toLowerCase();
  if (s === "completed" || s === "succeeded") return "green";
  if (s === "running" || s === "queued") return "yellow";
  if (s === "failed") return "rose";
  return "neutral";
}

export function BranchSwitcher({
  selectedBranch,
  branches,
  defaultBranch,
  totalScans = 0,
  loading = false,
  onSelectBranch,
}: Props) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const wrapRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (!wrapRef.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    window.addEventListener("keydown", onKey);
    const t = window.setTimeout(() => inputRef.current?.focus(), 0);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      window.removeEventListener("keydown", onKey);
      window.clearTimeout(t);
    };
  }, [open]);

  useEffect(() => {
    if (!open) setQuery("");
  }, [open]);

  const normalizedList = useMemo(() => {
    if (branches.length > 0) return branches;
    return [
      {
        name: defaultBranch || "main",
        is_default: true,
        watched: false,
      } satisfies ProjectBranchInfo,
    ];
  }, [branches, defaultBranch]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return normalizedList;
    return normalizedList.filter((b) => b.name.toLowerCase().includes(q));
  }, [normalizedList, query]);

  const displayLabel = selectedBranch === "all" ? "All branches" : selectedBranch;

  return (
    <div ref={wrapRef} className="relative inline-flex max-w-full">
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={`Select branch, current ${displayLabel}`}
        onClick={() => setOpen((v) => !v)}
        className="ss-btn ss-btn--secondary ss-btn--sm max-w-[230px]"
      >
        <RiGitBranchLine className="size-4 shrink-0 text-[var(--text-accent)]" aria-hidden="true" />
        <span className="truncate font-mono text-[12.5px]">{displayLabel}</span>
        <RiArrowDownSLine
          aria-hidden="true"
          className={cx("size-4 shrink-0 transition-transform", open && "rotate-180")}
        />
      </button>

      {open ? (
        <div
          role="listbox"
          aria-label="Branches"
          className="absolute left-0 top-[calc(100%+8px)] z-50 w-[300px] max-w-[calc(100vw-32px)] overflow-hidden rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] shadow-[var(--shadow-float)]"
        >
          <div className="border-b border-[var(--border-subtle)] p-2">
            <div className="flex h-8 items-center gap-2 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-surface)] px-2.5">
              <RiSearchLine className="size-3.5 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
              <input
                ref={inputRef}
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter branches…"
                aria-label="Filter branches"
                className="min-w-0 flex-1 border-0 bg-transparent text-[12.5px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
              />
            </div>
          </div>

          <div className="max-h-[290px] overflow-y-auto p-1.5">
            {!query.trim() ? (
              <button
                type="button"
                role="option"
                aria-selected={selectedBranch === "all"}
                onClick={() => {
                  onSelectBranch("all");
                  setOpen(false);
                }}
                className={cx(
                  "flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] border px-2.5 py-2 text-left transition-colors",
                  selectedBranch === "all"
                    ? "border-[var(--btn-primary-bg)] bg-[var(--bg-active-row)]"
                    : "border-transparent bg-transparent hover:bg-[var(--bg-subtle)]",
                )}
              >
                <span className="flex items-center gap-2 text-[12.5px] font-semibold text-[var(--text-primary)]">
                  <RiCheckLine
                    className={cx("size-4 shrink-0 text-[var(--text-accent)]", selectedBranch !== "all" && "opacity-0")}
                    aria-hidden="true"
                  />
                  <span>All branches</span>
                </span>
                <span className="font-mono text-[11.5px] text-[var(--text-muted)] tabular-nums">
                  {totalScans} scan{totalScans === 1 ? "" : "s"}
                </span>
              </button>
            ) : null}

            <div className="my-1 h-px bg-[var(--border-subtle)]" />

            {loading && branches.length === 0 ? (
              <p className="m-0 px-3 py-4 text-center text-[12px] text-[var(--text-muted)]">Loading branches…</p>
            ) : filtered.length === 0 ? (
              <p className="m-0 px-3 py-4 text-center text-[12px] text-[var(--text-muted)]">No matching branches</p>
            ) : (
              filtered.map((branch) => {
                const active = selectedBranch === branch.name;
                return (
                  <button
                    key={branch.name}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => {
                      onSelectBranch(branch.name);
                      setOpen(false);
                    }}
                    className={cx(
                      "flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] border px-2.5 py-2 text-left transition-colors",
                      active
                        ? "border-[var(--btn-primary-bg)] bg-[var(--bg-active-row)]"
                        : "border-transparent bg-transparent hover:bg-[var(--bg-subtle)]",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <RiCheckLine
                        className={cx("size-4 shrink-0 text-[var(--text-accent)]", !active && "opacity-0")}
                        aria-hidden="true"
                      />
                      <span className="flex min-w-0 flex-col">
                        <span className="flex flex-wrap items-center gap-1.5">
                          <code className="truncate font-mono text-[12px] font-semibold text-[var(--text-primary)]">
                            {branch.name}
                          </code>
                          {branch.is_default ? <Badge size="sm" tone="neutral">default</Badge> : null}
                          {branch.watched ? <Badge size="sm" tone="success">watched</Badge> : null}
                        </span>
                        {branch.latest_commit_short ? (
                          <span className="font-mono text-[11px] text-[var(--text-muted)]">
                            {branch.latest_commit_short}
                            {branch.findings_count !== null && branch.findings_count !== undefined
                              ? ` · ${branch.findings_count} findings`
                              : ""}
                          </span>
                        ) : null}
                      </span>
                    </span>
                    {branch.latest_status ? (
                      <StatusDot tone={branchTone(branch.latest_status)} label="" />
                    ) : null}
                  </button>
                );
              })
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
