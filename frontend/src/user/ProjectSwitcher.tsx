import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  RiAddLine,
  RiArrowDownSLine,
  RiCheckLine,
  RiFolderLine,
  RiSearchLine,
} from "@remixicon/react";
import { cx } from "@/utils/cx";
import { api } from "../lib/api";
import type { Project } from "../lib/workspace";

type Props = {
  /** Current project when on a detail page; omit on the all-projects list. */
  current?: Project | null;
  /** Optional preloaded list — avoids an extra fetch when the parent already has projects. */
  projects?: Project[];
  /** Show "All projects" row (useful on detail pages). */
  showAllLink?: boolean;
  /** Optional create action (e.g. open New project modal on the list page). */
  onNewProject?: () => void;
  /** Display style: heading integrates directly as page H1 switcher; pill renders boxed trigger. */
  variant?: "heading" | "pill";
  /** Compact pill for header actions (name + chevron only). */
  compact?: boolean;
  /** Align dropdown to the right edge of the trigger. */
  menuAlign?: "left" | "right";
  className?: string;
};

/** Workspace project picker — search and jump between projects. */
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
  const initial = (current?.name || "P").slice(0, 1).toUpperCase();

  function selectProject(id: string) {
    setOpen(false);
    navigate(`/user/projects/${id}`);
  }

  return (
    <div
      ref={wrapRef}
      className={cx(
        "relative inline-flex max-w-full",
        variant === "heading" && "-ml-1.5",
        className,
      )}
    >
      {variant === "heading" ? (
        <button
          type="button"
          aria-haspopup="listbox"
          aria-expanded={open}
          aria-label={`Switch project, current ${label}`}
          onClick={() => setOpen((v) => !v)}
          className={cx(
            "group inline-flex max-w-full cursor-pointer items-center gap-2.5 rounded-2xl px-1.5 py-1 text-left outline-none transition-colors duration-150 focus-visible:ring-2 focus-visible:ring-border-focus-ring",
            open
              ? "bg-background-secondary-default"
              : "hover:bg-background-secondary-default/80",
          )}
        >
          <span
            aria-hidden="true"
            className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 text-body-semibold text-white shadow-xs"
          >
            {initial}
          </span>
          <span className="truncate text-[1.625rem] leading-[1.2] font-semibold tracking-[-0.025em] text-text-primary sm:text-[1.875rem]">
            {label}
          </span>
          <RiArrowDownSLine
            aria-hidden
            className={cx(
              "size-5 shrink-0 text-text-tertiary transition-transform duration-150 group-hover:text-text-secondary",
              open && "rotate-180 text-accent-500",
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
          className={cx(
            "inline-flex max-w-full cursor-pointer items-center gap-2 rounded-xl border border-border-button-default bg-background-primary-default px-2.5 py-1.5 text-left transition-all outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
            open
              ? "border-accent-500 ring-2 ring-accent-500/15"
              : "hover:border-border-button-hover hover:bg-background-primary-hover",
          )}
        >
          <span
            aria-hidden="true"
            className="flex size-6 shrink-0 items-center justify-center rounded-md bg-accent-500/12 text-caption-1-semibold text-accent-600 dark:bg-accent-500/20 dark:text-accent-300"
          >
            {initial}
          </span>
          <span className="min-w-0 flex-1">
            {!compact && (
              <span className="block text-[10px] font-semibold tracking-wider text-text-tertiary uppercase">
                Project
              </span>
            )}
            <span className="block max-w-[170px] truncate text-body-medium text-text-primary">
              {label}
            </span>
          </span>
          <RiArrowDownSLine
            aria-hidden
            className={cx(
              "size-4 shrink-0 text-text-tertiary transition-transform duration-150",
              open && "rotate-180 text-accent-500",
            )}
          />
        </button>
      )}

      {open ? (
        <div
          role="listbox"
          aria-label="Switch project"
          className={cx(
            "absolute top-full z-50 mt-1.5 w-[min(340px,calc(100vw-32px))] overflow-hidden rounded-xl border border-separator-border bg-background-primary-default shadow-lg",
            menuAlign === "right" ? "right-0" : "left-0",
          )}
        >
          <div className="p-2.5 pb-1.5">
            <label className="flex h-9 cursor-text items-center gap-2 rounded-lg border border-border-button-default bg-background-secondary-default/70 px-2.5 text-foreground-icon-tertiary transition-colors focus-within:border-accent-500 focus-within:bg-background-primary-default focus-within:ring-2 focus-within:ring-border-focus-ring">
              <RiSearchLine className="size-4 shrink-0 text-foreground-icon-secondary" aria-hidden />
              <input
                ref={searchRef}
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Find a project…"
                aria-label="Find a project"
                className="min-w-0 flex-1 border-0 bg-transparent p-0 text-body-2-regular text-text-primary outline-none placeholder:text-text-tertiary"
              />
            </label>
          </div>

          <div className="flex items-center justify-between px-3 py-1 text-[11px] font-semibold tracking-wider text-text-tertiary uppercase">
            <span>{loading ? "Loading" : `${filtered.length} project${filtered.length === 1 ? "" : "s"}`}</span>
          </div>

          <div className="flex max-h-[260px] flex-col gap-0.5 overflow-y-auto px-1.5 pb-2">
            {loading ? (
              <p className="m-0 py-4 text-center text-body-2-regular text-text-tertiary">Loading projects…</p>
            ) : !filtered.length ? (
              <p className="m-0 py-4 text-center text-body-2-regular text-text-tertiary">
                {query.trim() ? "No matches for that search." : "No projects yet."}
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
                      "flex w-full cursor-pointer items-center gap-2.5 rounded-lg border-0 px-2 py-2 text-left transition-colors",
                      active
                        ? "bg-accent-500/10 text-text-primary dark:bg-accent-500/15"
                        : "bg-transparent text-text-primary hover:bg-background-secondary-default",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cx(
                        "flex size-7 shrink-0 items-center justify-center rounded-md text-caption-1-semibold",
                        active
                          ? "bg-accent-500 text-white"
                          : "bg-background-secondary-default text-text-secondary border border-separator-border",
                      )}
                    >
                      {p.name.slice(0, 1).toUpperCase()}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-body-medium text-text-primary">{p.name}</span>
                      <span className="block truncate font-mono text-caption-1-regular text-text-tertiary">
                        {p.github_repo_full_name || "No GitHub repo linked"}
                      </span>
                    </span>
                    {active && <RiCheckLine className="size-4 shrink-0 text-accent-500" aria-hidden />}
                  </button>
                );
              })
            )}
          </div>

          <div className="flex items-center gap-1.5 border-t border-separator-border bg-background-secondary-default/55 p-2">
            {showAllLink ? (
              <Link
                to="/user/projects"
                onClick={() => setOpen(false)}
                className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-caption-1-semibold text-text-secondary no-underline transition-colors hover:bg-background-primary-default hover:text-text-primary"
              >
                <RiFolderLine className="size-3.5" aria-hidden />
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
                className="flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-caption-1-semibold text-text-secondary transition-colors hover:bg-background-primary-default hover:text-text-primary"
              >
                <RiAddLine className="size-3.5" aria-hidden />
                New project
              </button>
            ) : (
              <Link
                to="/user/projects/new"
                onClick={() => setOpen(false)}
                className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-caption-1-semibold text-text-secondary no-underline transition-colors hover:bg-background-primary-default hover:text-text-primary"
              >
                <RiAddLine className="size-3.5" aria-hidden />
                New project
              </Link>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
