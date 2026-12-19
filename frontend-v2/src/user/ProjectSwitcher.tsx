import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { RiAddLine, RiArrowDownSLine, RiCheckLine, RiFolderLine, RiSearchLine } from "@remixicon/react";
import { api } from "@/lib/api";
import type { Project } from "@/lib/workspace";
import { cx } from "@/utils/cx";

type Props = {
  current?: Project | null;
  projects?: Project[];
  showAllLink?: boolean;
  onNewProject?: () => void;
  variant?: "heading" | "pill";
  compact?: boolean;
  menuAlign?: "left" | "right";
  className?: string;
};

export function ProjectSwitcher({
  current = null,
  projects: seeded,
  showAllLink = true,
  onNewProject,
  variant = "pill",
  compact = false,
  menuAlign = "left",
  className,
}: Props) {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<Project[]>(seeded || []);
  const [loading, setLoading] = useState(!seeded);
  const wrapRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (seeded) {
      setItems(seeded);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    api<{ items: Project[] }>("/workspace/projects")
      .then((data) => {
        if (!cancelled) setItems(data.items);
      })
      .catch(() => {
        if (!cancelled) setItems([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [seeded]);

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
    const t = window.setTimeout(() => searchRef.current?.focus(), 0);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      window.removeEventListener("keydown", onKey);
      window.clearTimeout(t);
    };
  }, [open]);

  useEffect(() => {
    if (!open) setQuery("");
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.github_repo_full_name || "").toLowerCase().includes(q) ||
        (p.description || "").toLowerCase().includes(q),
    );
  }, [items, query]);

  const label = current?.name || "All projects";

  function selectProject(id: string) {
    setOpen(false);
    navigate(`/user/projects/${id}`);
  }

  return (
    <div ref={wrapRef} className={cx("relative inline-flex max-w-full", className)}>
      {variant === "heading" ? (
        <button
          type="button"
          aria-haspopup="listbox"
          aria-expanded={open}
          aria-label={`Switch project, current ${label}`}
          onClick={() => setOpen((v) => !v)}
          className="group inline-flex max-w-full cursor-pointer items-center gap-2 rounded-[6px] border border-transparent px-1.5 py-0.5 text-left transition-colors outline-none hover:border-[var(--border-subtle)] hover:bg-[var(--bg-subtle)] focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]"
        >
          <span className="truncate text-[24px] leading-[1.18] font-bold tracking-[-0.025em] text-[var(--text-primary)]">
            {label}
          </span>
          <RiArrowDownSLine
            aria-hidden="true"
            className={cx(
              "size-5 shrink-0 text-[var(--text-muted)] transition-transform duration-150 group-hover:text-[var(--text-primary)]",
              open && "rotate-180 text-[var(--text-accent)]",
            )}
          />
        </button>
      ) : (
        <button
          type="button"
          aria-haspopup="listbox"
          aria-expanded={open}
          aria-label={`Switch project, current ${label}`}
          onClick={() => setOpen((v) => !v)}
          className="ss-btn ss-btn--secondary ss-btn--sm max-w-[240px]"
        >
          <RiFolderLine className="size-4 shrink-0 text-[var(--text-accent)]" aria-hidden="true" />
          {!compact ? <span className="text-[var(--text-muted)]">Project:</span> : null}
          <span className="truncate">{label}</span>
          <RiArrowDownSLine
            aria-hidden="true"
            className={cx("size-4 shrink-0 transition-transform", open && "rotate-180")}
          />
        </button>
      )}

      {open ? (
        <div
          role="listbox"
          aria-label="Switch project"
          className={cx(
            "absolute top-full z-50 mt-1.5 w-[min(340px,calc(100vw-32px))] overflow-hidden rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] shadow-[var(--shadow-float)]",
            menuAlign === "right" ? "right-0" : "left-0",
          )}
        >
          <div className="border-b border-[var(--border-subtle)] p-2">
            <div className="flex h-8 items-center gap-2 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-surface)] px-2.5 focus-within:border-[var(--focus-ring)]">
              <RiSearchLine className="size-3.5 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
              <input
                ref={searchRef}
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Find a project…"
                aria-label="Find a project"
                className="min-w-0 flex-1 border-0 bg-transparent text-[12.5px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
              />
            </div>
          </div>

          <div className="flex max-h-[260px] flex-col gap-0.5 overflow-y-auto p-1.5">
            {loading ? (
              <p className="m-0 py-4 text-center text-[12.5px] text-[var(--text-muted)]">Loading projects…</p>
            ) : !filtered.length ? (
              <p className="m-0 py-4 text-center text-[12.5px] text-[var(--text-muted)]">
                {query.trim() ? "No matching projects." : "No projects yet."}
              </p>
            ) : (
              filtered.map((p) => {
                const active = current?.id === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => selectProject(p.id)}
                    className={cx(
                      "flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] border px-2 py-2 text-left transition-colors",
                      active
                        ? "border-[var(--btn-primary-bg)] bg-[var(--bg-active-row)]"
                        : "border-transparent bg-transparent hover:bg-[var(--bg-subtle)]",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cx(
                        "flex size-7 shrink-0 items-center justify-center rounded-[5px] border text-[11px] font-bold",
                        active
                          ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                          : "border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-primary)]",
                      )}
                    >
                      {p.name.slice(0, 1).toUpperCase()}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] font-semibold text-[var(--text-primary)]">
                        {p.name}
                      </span>
                      <span className="block truncate font-mono text-[11px] text-[var(--text-muted)]">
                        {p.github_repo_full_name || "No GitHub repo linked"}
                      </span>
                    </span>
                    {active ? <RiCheckLine className="size-4 shrink-0 text-[var(--text-accent)]" aria-hidden="true" /> : null}
                  </button>
                );
              })
            )}
          </div>

          <div className="flex items-center gap-1.5 border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)] p-2">
            {showAllLink ? (
              <Link
                to="/user/projects"
                onClick={() => setOpen(false)}
                className="flex flex-1 items-center justify-center gap-1.5 rounded-[5px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] font-semibold text-[var(--text-primary)] no-underline hover:bg-[var(--bg-hover)]"
              >
                <RiFolderLine className="size-3.5" aria-hidden="true" />
                All projects
              </Link>
            ) : null}
            {onNewProject ? (
              <button
                type="button"
                onClick={() => {
                  setOpen(false);
                  onNewProject();
                }}
                className="flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-[5px] border border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] px-2.5 py-1.5 text-[12px] font-semibold text-[var(--btn-primary-ink)]"
              >
                <RiAddLine className="size-3.5" aria-hidden="true" />
                New project
              </button>
            ) : (
              <Link
                to="/user/projects/new"
                onClick={() => setOpen(false)}
                className="flex flex-1 items-center justify-center gap-1.5 rounded-[5px] border border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] px-2.5 py-1.5 text-[12px] font-semibold text-[var(--btn-primary-ink)] no-underline"
              >
                <RiAddLine className="size-3.5" aria-hidden="true" />
                New project
              </Link>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
