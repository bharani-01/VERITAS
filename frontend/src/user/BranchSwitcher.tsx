import { useEffect, useMemo, useRef, useState } from "react";
import { RiArrowDownSLine, RiCheckLine, RiGitBranchLine, RiSearchLine } from "@remixicon/react";
import { cx } from "@/utils/cx";
import { Chip, StatusDot } from "../components/boardui/Chip";
import type { ProjectBranchInfo } from "../lib/workspace";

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

/** GitHub-style branch selector placed beside the workspace Project dropdown. */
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
        className={cx(
          "inline-flex h-9 max-w-[240px] cursor-pointer items-center gap-2 rounded-xl border border-border-button-default bg-background-primary-default px-3 text-body-2-medium text-text-primary transition-all outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
          open
            ? "border-accent-500 ring-2 ring-accent-500/15"
            : "hover:border-border-button-hover hover:bg-background-secondary-default/70",
        )}
      >
        <RiGitBranchLine className="size-4 shrink-0 text-accent-500" aria-hidden />
        <span className="truncate font-mono text-[13px]">{displayLabel}</span>
        <RiArrowDownSLine
          aria-hidden
          className={cx(
            "size-4 shrink-0 text-text-tertiary transition-transform duration-150",
            open && "rotate-180 text-accent-500",
          )}
        />
      </button>

      {open ? (
        <div
          role="listbox"
          aria-label="Branches"
          className="absolute left-0 top-[calc(100%+6px)] z-50 w-[300px] max-w-[calc(100vw-32px)] overflow-hidden rounded-2xl border border-border-button-default bg-background-primary-default shadow-dropdown"
        >
          <div className="border-b border-separator-border p-2">
            <div className="flex items-center gap-2 rounded-lg border border-border-button-default bg-background-secondary-default/65 px-2.5">
              <RiSearchLine className="size-3.5 shrink-0 text-text-tertiary" aria-hidden />
              <input
                ref={inputRef}
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter branches…"
                aria-label="Filter branches"
                className="h-8 min-w-0 flex-1 border-0 bg-transparent text-caption-1-regular text-text-primary outline-none placeholder:text-text-tertiary"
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
                  "flex w-full cursor-pointer items-center justify-between gap-2 rounded-xl border-0 px-2.5 py-2 text-left transition-colors",
                  selectedBranch === "all"
                    ? "bg-accent-50/60 text-text-primary dark:bg-accent-950/30"
                    : "bg-transparent text-text-secondary hover:bg-background-secondary-default hover:text-text-primary",
                )}
              >
                <span className="flex items-center gap-2 text-body-2-semibold text-text-primary">
                  <RiCheckLine
                    className={cx(
                      "size-4 shrink-0 text-accent-500",
                      selectedBranch !== "all" && "opacity-0",
                    )}
                    aria-hidden
                  />
                  <span>All branches</span>
                </span>
                <span className="text-caption-1-regular text-text-tertiary tabular-nums">
                  {totalScans} scan{totalScans === 1 ? "" : "s"}
                </span>
              </button>
            ) : null}

            <div className="my-1 h-px bg-separator-border" />

            {loading && branches.length === 0 ? (
              <p className="m-0 px-3 py-4 text-center text-caption-1-regular text-text-tertiary">
                Loading branches…
              </p>
            ) : filtered.length === 0 ? (
              <p className="m-0 px-3 py-4 text-center text-caption-1-regular text-text-tertiary">
                No matching branches
              </p>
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
                      "flex w-full cursor-pointer items-center justify-between gap-2 rounded-xl border-0 px-2.5 py-2 text-left transition-colors",
                      active
                        ? "bg-accent-50/60 text-text-primary dark:bg-accent-950/30"
                        : "bg-transparent text-text-secondary hover:bg-background-secondary-default hover:text-text-primary",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <RiCheckLine
                        className={cx("size-4 shrink-0 text-accent-500", !active && "opacity-0")}
                        aria-hidden
                      />
                      <span className="flex min-w-0 flex-col">
                        <span className="flex items-center gap-1.5">
                          <code className="truncate font-mono text-[12px] font-medium text-text-primary">
                            {branch.name}
                          </code>
                          {branch.is_default ? (
                            <Chip variant="caption" color="neutral">
                              default
                            </Chip>
                          ) : null}
                          {branch.watched ? (
                            <Chip variant="caption" color="lime">
                              watched
                            </Chip>
                          ) : null}
                        </span>
                        {branch.latest_commit_short ? (
                          <span className="font-mono text-[11px] text-text-tertiary">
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
