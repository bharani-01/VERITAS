import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { LoadingMark } from "../components/LoadingMark";
import { api } from "../lib/api";
import { formatLocalDateTime } from "../lib/time";

type Mount = {
  mountpoint: string;
  source: string;
  fstype: string;
  size?: string | null;
  used?: string | null;
  avail?: string | null;
  percent?: number | null;
};

type FsEntry = {
  name: string;
  type: "file" | "dir" | string;
  size: number | null;
  mtime: string | null;
  mode: string | null;
  is_symlink?: boolean;
  download_blocked?: boolean;
};

type ListResponse = {
  root: string;
  path: string;
  absolute: string;
  breadcrumbs: { name: string; path: string }[];
  entries: FsEntry[];
  total: number;
  limit: number;
  offset: number;
};

function formatBytes(n: number | null | undefined): string {
  if (n == null || Number.isNaN(n)) return "—";
  let size = n;
  for (const unit of ["B", "KB", "MB", "GB", "TB"]) {
    if (size < 1024 || unit === "TB") {
      return unit === "B" ? `${size} ${unit}` : `${size.toFixed(1)} ${unit}`;
    }
    size /= 1024;
  }
  return `${n} B`;
}

function joinRel(base: string, name: string): string {
  const clean = (base || "").replace(/^\/+|\/+$/g, "");
  return clean ? `${clean}/${name}` : name;
}

function EntryIcon({ type, size = 18 }: { type: string; size?: number }) {
  if (type === "dir") {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="#f59e0b" stroke="#d97706" strokeWidth="1.5" aria-hidden="true">
        <path d="M3 6a2 2 0 0 1 2-2h4.5l2 2H19a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z" />
      </svg>
    );
  }
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <polyline points="14 2 14 8 20 8" />
    </svg>
  );
}

/** Admin host File Explorer — browse mounted disks, navigate folders, inspect & download files. */
export function AdminFilesPage() {
  const [mounts, setMounts] = useState<Mount[]>([]);
  const [root, setRoot] = useState<string>("");
  const [path, setPath] = useState("");
  const [history, setHistory] = useState<string[]>([""]);
  const [histIdx, setHistIdx] = useState(0);
  const [listing, setListing] = useState<ListResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingMounts, setLoadingMounts] = useState(true);
  const [loadingList, setLoadingList] = useState(false);
  const [downloading, setDownloading] = useState<string | null>(null);

  const [viewMode, setViewMode] = useState<"list" | "grid">("list");
  const [filterText, setFilterText] = useState("");
  const [sortBy, setSortBy] = useState<"name" | "size" | "mtime">("name");
  const [selectedName, setSelectedName] = useState<string | null>(null);

  const loadMounts = useCallback(async () => {
    setLoadingMounts(true);
    setError(null);
    try {
      const data = await api<{ mounts: Mount[] }>("/admin/fs/mounts");
      const list = data.mounts || [];
      setMounts(list);
      setRoot((prev) => {
        if (prev && list.some((m) => m.mountpoint === prev)) return prev;
        const prefer = list.find((m) => m.mountpoint === "/data") || list[0];
        return prefer?.mountpoint || "";
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load mounts.");
    } finally {
      setLoadingMounts(false);
    }
  }, []);

  const loadList = useCallback(
    async (nextRoot: string, nextPath: string, pushHistory = true) => {
      if (!nextRoot) return;
      setLoadingList(true);
      setError(null);
      setSelectedName(null);
      try {
        const params = new URLSearchParams({
          root: nextRoot,
          path: nextPath || "",
          limit: "500",
          offset: "0",
        });
        const data = await api<ListResponse>(`/admin/fs/list?${params.toString()}`);
        setListing(data);
        const resolved = data.path || "";
        setPath(resolved);
        if (pushHistory) {
          setHistory((prev) => [...prev.slice(0, histIdx + 1), resolved]);
          setHistIdx((prev) => prev + 1);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Unable to list directory.");
        setListing(null);
      } finally {
        setLoadingList(false);
      }
    },
    [histIdx],
  );

  useEffect(() => {
    void loadMounts();
  }, [loadMounts]);

  useEffect(() => {
    if (!root) return;
    setHistory([""]);
    setHistIdx(0);
    void loadList(root, "", false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [root]);

  async function downloadFile(relPath: string, name: string) {
    setDownloading(name);
    setError(null);
    try {
      const params = new URLSearchParams({ root, path: relPath });
      const response = await fetch(`/admin/fs/download?${params.toString()}`, {
        credentials: "same-origin",
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        const detail = (data as { detail?: string }).detail;
        throw new Error(detail || "Download failed.");
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed.");
    } finally {
      setDownloading(null);
    }
  }

  function openDir(name: string) {
    const next = joinRel(path, name);
    void loadList(root, next, true);
  }

  function goBack() {
    if (histIdx <= 0) return;
    const nextIdx = histIdx - 1;
    setHistIdx(nextIdx);
    void loadList(root, history[nextIdx], false);
  }

  function goForward() {
    if (histIdx >= history.length - 1) return;
    const nextIdx = histIdx + 1;
    setHistIdx(nextIdx);
    void loadList(root, history[nextIdx], false);
  }

  function goUp() {
    if (!path) return;
    const parts = path.split("/").filter(Boolean);
    parts.pop();
    void loadList(root, parts.join("/"), true);
  }

  const visibleEntries = useMemo(() => {
    const raw = listing?.entries || [];
    const q = filterText.trim().toLowerCase();
    const filtered = q ? raw.filter((e) => e.name.toLowerCase().includes(q)) : raw;
    return [...filtered].sort((a, b) => {
      if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
      if (sortBy === "size") return (b.size || 0) - (a.size || 0);
      if (sortBy === "mtime") return String(b.mtime || "").localeCompare(String(a.mtime || ""));
      return a.name.localeCompare(b.name);
    });
  }, [listing?.entries, filterText, sortBy]);

  const selectedEntry = useMemo(
    () => visibleEntries.find((e) => e.name === selectedName) || null,
    [visibleEntries, selectedName],
  );

  if (loadingMounts && !mounts.length) {
    return (
      <main className="admin-main">
        <LoadingMark label="Loading disks…" />
      </main>
    );
  }

  return (
    <main className="admin-main">
      <header className="admin-header">
        <div>
          <div className="eyebrow">Host</div>
          <h1>File Explorer</h1>
          <p>Browse mounted disks and download files. Secret paths (env keys, private keys, shadow) are blocked.</p>
        </div>
        <button type="button" className="sec-btn-outline" onClick={() => void loadMounts()}>
          Refresh disks
        </button>
      </header>

      {error ? (
        <div className="notice error" role="alert" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      <div className="admin-split">
        <aside className="admin-side-nav" aria-label="Disks and quick locations">
          <div className="admin-side-group">
            <div className="admin-side-label">Drives &amp; Mounts</div>
            {mounts.map((m) => {
              const active = m.mountpoint === root;
              const pct = m.percent ?? 0;
              return (
                <button
                  type="button"
                  key={m.mountpoint}
                  className={`admin-side-item ${active ? "active" : ""}`}
                  onClick={() => setRoot(m.mountpoint)}
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 4 }}
                >
                  <span style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span>{m.mountpoint}</span>
                    <span className="admin-side-count">{pct}%</span>
                  </span>
                  <small style={{ fontSize: "0.72rem", color: "var(--muted)" }}>
                    {m.used || "—"} / {m.size || "—"} ({m.fstype || "disk"})
                  </small>
                </button>
              );
            })}
          </div>

          {root === "/" && (
            <div className="admin-side-group">
              <div className="admin-side-label">Quick Access</div>
              {[
                { label: "VERITAS App", p: "opt/veritas" },
                { label: "System Logs", p: "var/log" },
                { label: "Nginx Config", p: "etc/nginx" },
                { label: "Temp", p: "tmp" },
              ].map((q) => (
                <button
                  key={q.p}
                  type="button"
                  className={`admin-side-item ${path === q.p ? "active" : ""}`}
                  onClick={() => void loadList(root, q.p, true)}
                >
                  <span>{q.label}</span>
                </button>
              ))}
            </div>
          )}
        </aside>

        <div className="admin-split-content">
          <section className="fe-shell">
            <div className="fe-toolbar">
              <div className="fe-nav-btns">
                <button
                  type="button"
                  className="fe-icon-btn"
                  title="Back"
                  aria-label="Back"
                  disabled={histIdx <= 0 || loadingList}
                  onClick={goBack}
                >
                  ←
                </button>
                <button
                  type="button"
                  className="fe-icon-btn"
                  title="Forward"
                  aria-label="Forward"
                  disabled={histIdx >= history.length - 1 || loadingList}
                  onClick={goForward}
                >
                  →
                </button>
                <button
                  type="button"
                  className="fe-icon-btn"
                  title="Up one folder"
                  aria-label="Up one folder"
                  disabled={!path || loadingList}
                  onClick={goUp}
                >
                  ↑
                </button>
                <button
                  type="button"
                  className="fe-icon-btn"
                  title="Refresh"
                  aria-label="Refresh"
                  disabled={!root || loadingList}
                  onClick={() => void loadList(root, path, false)}
                >
                  ↻
                </button>
              </div>

              <div className="fe-address" aria-label="Breadcrumb path">
                <button type="button" className="fs-crumb" onClick={() => void loadList(root, "", true)} disabled={!root}>
                  {root || "/"}
                </button>
                {(listing?.breadcrumbs || []).map((c) => (
                  <span key={c.path} className="fs-crumb-wrap">
                    <span className="fs-crumb-sep">/</span>
                    <button type="button" className="fs-crumb" onClick={() => void loadList(root, c.path, true)}>
                      {c.name}
                    </button>
                  </span>
                ))}
              </div>

              <div className="fe-tools">
                <input
                  type="search"
                  placeholder="Filter folder…"
                  aria-label="Filter folder"
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  style={{ minWidth: 140 }}
                />
                <select aria-label="Sort by" value={sortBy} onChange={(e) => setSortBy(e.target.value as "name" | "size" | "mtime")}>
                  <option value="name">Sort: Name</option>
                  <option value="size">Sort: Size</option>
                  <option value="mtime">Sort: Modified</option>
                </select>
                <div className="fe-nav-btns" role="group" aria-label="View mode">
                  <button
                    type="button"
                    className={`fe-icon-btn ${viewMode === "list" ? "active" : ""}`}
                    title="List view"
                    onClick={() => setViewMode("list")}
                  >
                    ☰
                  </button>
                  <button
                    type="button"
                    className={`fe-icon-btn ${viewMode === "grid" ? "active" : ""}`}
                    title="Grid view"
                    onClick={() => setViewMode("grid")}
                  >
                    ⊞
                  </button>
                </div>
              </div>
            </div>

            {loadingList ? (
              <div style={{ padding: 24 }}>
                <LoadingMark label="Listing…" />
              </div>
            ) : !listing ? (
              <div className="empty-state">Select a disk to browse.</div>
            ) : visibleEntries.length === 0 ? (
              <div className="empty-state">
                {filterText ? "No items match your filter." : "This folder is empty."}
              </div>
            ) : viewMode === "grid" ? (
              <div className="fe-grid">
                {visibleEntries.map((entry) => {
                  const rel = joinRel(path, entry.name);
                  const isSel = selectedName === entry.name;
                  return (
                    <button
                      type="button"
                      key={`${entry.type}:${entry.name}`}
                      className={`fe-tile ${isSel ? "selected" : ""}`}
                      onClick={() => setSelectedName(entry.name)}
                      onDoubleClick={() => {
                        if (entry.type === "dir") openDir(entry.name);
                        else if (!entry.download_blocked) void downloadFile(rel, entry.name);
                      }}
                    >
                      <EntryIcon type={entry.type} size={32} />
                      <span className="fe-tile-name">{entry.name}</span>
                      <span className="fe-tile-meta">
                        {entry.type === "dir" ? "Folder" : formatBytes(entry.size)}
                      </span>
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="table-wrap" style={{ border: "none", margin: 0 }}>
                <table className="audit-table fs-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Size</th>
                      <th>Modified</th>
                      <th>Mode</th>
                      <th className="col-actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {visibleEntries.map((entry) => {
                      const rel = joinRel(path, entry.name);
                      const when = entry.mtime ? formatLocalDateTime(entry.mtime) : "—";
                      const isSel = selectedName === entry.name;
                      return (
                        <tr
                          key={`${entry.type}:${entry.name}`}
                          className={isSel ? "fe-row-selected" : undefined}
                          onClick={() => setSelectedName(entry.name)}
                          onDoubleClick={() => {
                            if (entry.type === "dir") openDir(entry.name);
                          }}
                        >
                          <td>
                            {entry.type === "dir" ? (
                              <button
                                type="button"
                                className="fe-entry-btn"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  openDir(entry.name);
                                }}
                              >
                                <EntryIcon type="dir" />
                                <span>{entry.name}</span>
                              </button>
                            ) : (
                              <span className="fe-entry-btn" style={{ cursor: "default" }}>
                                <EntryIcon type="file" />
                                <span>
                                  {entry.name}
                                  {entry.is_symlink ? <span className="muted"> (link)</span> : null}
                                </span>
                              </span>
                            )}
                          </td>
                          <td>{entry.type === "file" ? formatBytes(entry.size) : "—"}</td>
                          <td>{when}</td>
                          <td>
                            <code className="fs-mode">{entry.mode || "—"}</code>
                          </td>
                          <td className="fs-actions">
                            {entry.type === "file" ? (
                              entry.download_blocked ? (
                                <span className="muted">Blocked</span>
                              ) : (
                                <button
                                  type="button"
                                  className="sec-btn-outline"
                                  disabled={downloading === entry.name}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void downloadFile(rel, entry.name);
                                  }}
                                >
                                  {downloading === entry.name ? "…" : "Download"}
                                </button>
                              )
                            ) : (
                              <button
                                type="button"
                                className="sec-btn-outline"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  openDir(entry.name);
                                }}
                              >
                                Open
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            <div className="fe-statusbar">
              <span>
                {visibleEntries.length} of {listing?.total ?? 0} item(s)
                {listing?.absolute ? ` · ${listing.absolute}` : ""}
              </span>
              {selectedEntry ? (
                <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                  <strong>{selectedEntry.name}</strong>
                  <span>{selectedEntry.type === "dir" ? "Folder" : formatBytes(selectedEntry.size)}</span>
                  {selectedEntry.type === "file" && !selectedEntry.download_blocked && (
                    <button
                      type="button"
                      className="sec-btn-outline"
                      disabled={downloading === selectedEntry.name}
                      onClick={() => void downloadFile(joinRel(path, selectedEntry.name), selectedEntry.name)}
                    >
                      {downloading === selectedEntry.name ? "Downloading…" : "Download"}
                    </button>
                  )}
                </span>
              ) : (
                <span>Tip: double-click folders to open, or switch between List and Grid view.</span>
              )}
            </div>
          </section>

          <p className="muted" style={{ marginTop: 12 }}>
            <Link to="/admin/security?tab=events">Security &amp; Audit</Link> records every list and download.
          </p>
        </div>
      </div>
    </main>
  );
}
