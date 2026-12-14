import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import { LoadingMark } from "../components/LoadingMark";
import { BuiPageHeader, BuiSearchPill } from "../components/boardui/MarketingWidgets";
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

type PreviewResponse = {
  kind: "text" | "image" | "pdf" | "binary";
  name: string;
  mime: string;
  size: number;
  truncated: boolean;
  content?: string;
};

const IMAGE_EXTS = new Set(["png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp"]);
const LOG_EXTS = new Set(["log", "csv", "tsv", "json", "yml", "yaml", "xml"]);

function extOf(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx > 0 ? name.slice(idx + 1).toLowerCase() : "";
}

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

function EntryIcon({ type, name, size = 18 }: { type: string; name?: string; size?: number }) {
  if (type === "dir") {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="#f59e0b" stroke="#d97706" strokeWidth="1.5" aria-hidden="true">
        <path d="M3 6a2 2 0 0 1 2-2h4.5l2 2H19a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z" />
      </svg>
    );
  }
  const ext = extOf(name || "");
  const color = IMAGE_EXTS.has(ext)
    ? "#0284c7"
    : ext === "pdf"
    ? "#dc2626"
    : LOG_EXTS.has(ext)
    ? "#7c3aed"
    : "currentColor";
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="1.7" aria-hidden="true">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <polyline points="14 2 14 8 20 8" />
    </svg>
  );
}

/** Admin Google Drive–style File Explorer with live file preview & inspector. */
export function AdminFilesPage() {
  const outlet = useOutletContext<{ onOpenMobileNav?: () => void } | null>();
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

  const [viewMode, setViewMode] = useState<"grid" | "list">("grid");
  const [filterText, setFilterText] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | "dirs" | "images" | "logs" | "files">("all");
  const [sortBy, setSortBy] = useState<"name" | "size" | "mtime">("name");
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [showInspector, setShowInspector] = useState(true);

  // Live Preview Modal state
  const [previewTarget, setPreviewTarget] = useState<{ entry: FsEntry; relPath: string } | null>(null);
  const [previewData, setPreviewData] = useState<PreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [wrapLines, setWrapLines] = useState(true);
  const [prettyJson, setPrettyJson] = useState(false);
  const [copiedNotice, setCopiedNotice] = useState<string | null>(null);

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

  const openPreview = useCallback(
    async (entry: FsEntry, relPath: string) => {
      if (entry.type === "dir") {
        void loadList(root, relPath, true);
        return;
      }
      setPreviewTarget({ entry, relPath });
      setPreviewData(null);
      setPreviewError(null);
      setPrettyJson(false);
      if (entry.download_blocked) {
        setPreviewError("Preview and download of this file are blocked for security.");
        return;
      }
      setPreviewLoading(true);
      try {
        const params = new URLSearchParams({ root, path: relPath });
        const data = await api<PreviewResponse>(`/admin/fs/preview?${params.toString()}`);
        setPreviewData(data);
      } catch (err) {
        setPreviewError(err instanceof Error ? err.message : "Unable to preview file.");
      } finally {
        setPreviewLoading(false);
      }
    },
    [root, loadList],
  );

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
    void loadList(root, joinRel(path, name), true);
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
    const filtered = raw.filter((e) => {
      if (q && !e.name.toLowerCase().includes(q)) return false;
      if (typeFilter === "dirs") return e.type === "dir";
      if (typeFilter === "files") return e.type === "file";
      if (typeFilter === "images") return e.type === "file" && IMAGE_EXTS.has(extOf(e.name));
      if (typeFilter === "logs") return e.type === "file" && LOG_EXTS.has(extOf(e.name));
      return true;
    });
    return [...filtered].sort((a, b) => {
      if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
      if (sortBy === "size") return (b.size || 0) - (a.size || 0);
      if (sortBy === "mtime") return String(b.mtime || "").localeCompare(String(a.mtime || ""));
      return a.name.localeCompare(b.name);
    });
  }, [listing?.entries, filterText, typeFilter, sortBy]);

  const folderEntries = useMemo(() => visibleEntries.filter((e) => e.type === "dir"), [visibleEntries]);
  const fileEntries = useMemo(() => visibleEntries.filter((e) => e.type !== "dir"), [visibleEntries]);

  const selectedEntry = useMemo(
    () => visibleEntries.find((e) => e.name === selectedName) || null,
    [visibleEntries, selectedName],
  );

  // Keyboard navigation in preview modal (Esc, Left/Right arrows)
  useEffect(() => {
    if (!previewTarget) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setPreviewTarget(null);
        return;
      }
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        const idx = fileEntries.findIndex((f) => f.name === previewTarget?.entry.name);
        if (idx === -1 || fileEntries.length <= 1) return;
        const nextIdx = e.key === "ArrowRight" ? (idx + 1) % fileEntries.length : (idx - 1 + fileEntries.length) % fileEntries.length;
        const nextFile = fileEntries[nextIdx];
        void openPreview(nextFile, joinRel(path, nextFile.name));
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [previewTarget, fileEntries, path, openPreview]);

  const renderedPreviewText = useMemo(() => {
    if (previewData?.kind !== "text") return "";
    const text = previewData.content || "";
    if (!prettyJson) return text;
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }, [previewData, prettyJson]);

  function copyText(text: string, label: string) {
    navigator.clipboard.writeText(text).then(() => {
      setCopiedNotice(label);
      window.setTimeout(() => setCopiedNotice(null), 2000);
    }).catch(() => {});
  }

  if (loadingMounts && !mounts.length) {
    return (
      <main className="admin-main">
        <LoadingMark label="Loading drives…" />
      </main>
    );
  }

  return (
    <main className="admin-main">
      <BuiPageHeader
        breadcrumbs={[
          { label: "Administration", to: "/admin" },
          { label: "File Explorer" },
        ]}
        title="File Explorer"
        subtitle="Host disk browser with live preview. Secret paths (env keys, private keys, shadow) are blocked."
        onOpenMobileNav={outlet?.onOpenMobileNav}
        actions={
          <>
            <button
              type="button"
              className="sec-btn-outline"
              onClick={() => setShowInspector((v) => !v)}
            >
              {showInspector ? "Hide details" : "Show details"}
            </button>
            <button type="button" className="sec-btn-outline" onClick={() => void loadMounts()}>
              Refresh drives
            </button>
          </>
        }
      />

      {error ? (
        <div className="notice error" role="alert" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      <div className="admin-split">
        <aside className="admin-side-nav" aria-label="Drives and quick locations">
          <div className="admin-side-group">
            <div className="admin-side-label">My Drives</div>
            {mounts.map((m) => {
              const active = m.mountpoint === root;
              const pct = m.percent ?? 0;
              return (
                <button
                  type="button"
                  key={m.mountpoint}
                  className={`admin-side-item ${active ? "active" : ""}`}
                  onClick={() => setRoot(m.mountpoint)}
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 5 }}
                >
                  <span style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span>{m.mountpoint}</span>
                    <span className="admin-side-count">{pct}%</span>
                  </span>
                  <span className="fs-mount-bar" aria-hidden="true" style={{ margin: 0 }}>
                    <span style={{ width: `${Math.min(100, Math.max(0, pct))}%` }} />
                  </span>
                  <small style={{ fontSize: "0.72rem", color: "var(--muted)" }}>
                    {m.used || "—"} of {m.size || "—"} used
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
          <div className={`gd-workspace ${showInspector ? "with-inspector" : ""}`}>
            <section className="fe-shell">
              <div className="fe-toolbar">
                <div className="fe-nav-btns">
                  <button type="button" className="fe-icon-btn" title="Back" disabled={histIdx <= 0 || loadingList} onClick={goBack}>
                    ←
                  </button>
                  <button type="button" className="fe-icon-btn" title="Forward" disabled={histIdx >= history.length - 1 || loadingList} onClick={goForward}>
                    →
                  </button>
                  <button type="button" className="fe-icon-btn" title="Up" disabled={!path || loadingList} onClick={goUp}>
                    ↑
                  </button>
                  <button type="button" className="fe-icon-btn" title="Refresh" disabled={!root || loadingList} onClick={() => void loadList(root, path, false)}>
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
                  <BuiSearchPill
                    value={filterText}
                    onChange={setFilterText}
                    placeholder="Search in folder…"
                    ariaLabel="Search in folder"
                    className="min-w-[160px]"
                  />
                  <select aria-label="Filter type" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value as typeof typeFilter)}>
                    <option value="all">All types</option>
                    <option value="dirs">Folders</option>
                    <option value="files">Files</option>
                    <option value="logs">Config &amp; Logs</option>
                    <option value="images">Images</option>
                  </select>
                  <select aria-label="Sort by" value={sortBy} onChange={(e) => setSortBy(e.target.value as typeof sortBy)}>
                    <option value="name">Name</option>
                    <option value="size">Size</option>
                    <option value="mtime">Modified</option>
                  </select>
                  <div className="fe-nav-btns" role="group" aria-label="View mode">
                    <button
                      type="button"
                      className={`fe-icon-btn ${viewMode === "grid" ? "active" : ""}`}
                      title="Grid view"
                      onClick={() => setViewMode("grid")}
                    >
                      ⊞
                    </button>
                    <button
                      type="button"
                      className={`fe-icon-btn ${viewMode === "list" ? "active" : ""}`}
                      title="List view"
                      onClick={() => setViewMode("list")}
                    >
                      ☰
                    </button>
                  </div>
                </div>
              </div>

              {loadingList ? (
                <div style={{ padding: 24 }}>
                  <LoadingMark label="Loading folder…" />
                </div>
              ) : !listing ? (
                <div className="empty-state">Select a drive to browse.</div>
              ) : visibleEntries.length === 0 ? (
                <div className="empty-state">
                  {filterText || typeFilter !== "all" ? "No items match your filters." : "This folder is empty."}
                </div>
              ) : viewMode === "grid" ? (
                <div>
                  {folderEntries.length > 0 && (
                    <>
                      <div className="gd-section-label">Folders ({folderEntries.length})</div>
                      <div className="gd-folders-grid">
                        {folderEntries.map((entry) => {
                          const isSel = selectedName === entry.name;
                          return (
                            <button
                              type="button"
                              key={`dir:${entry.name}`}
                              className={`gd-folder-card ${isSel ? "selected" : ""}`}
                              onClick={() => setSelectedName(entry.name)}
                              onDoubleClick={() => openDir(entry.name)}
                            >
                              <EntryIcon type="dir" size={20} />
                              <span className="gd-folder-name" title={entry.name}>{entry.name}</span>
                            </button>
                          );
                        })}
                      </div>
                    </>
                  )}

                  {fileEntries.length > 0 && (
                    <>
                      <div className="gd-section-label">Files ({fileEntries.length})</div>
                      <div className="gd-files-grid">
                        {fileEntries.map((entry) => {
                          const rel = joinRel(path, entry.name);
                          const ext = extOf(entry.name) || "file";
                          const isImg = IMAGE_EXTS.has(ext) && !entry.download_blocked;
                          const isSel = selectedName === entry.name;
                          const rawUrl = `/admin/fs/raw?${new URLSearchParams({ root, path: rel }).toString()}`;
                          return (
                            <button
                              type="button"
                              key={`file:${entry.name}`}
                              className={`gd-file-card ${isSel ? "selected" : ""}`}
                              onClick={() => setSelectedName(entry.name)}
                              onDoubleClick={() => void openPreview(entry, rel)}
                            >
                              <div className="gd-file-thumb">
                                {isImg ? (
                                  <img src={rawUrl} alt={entry.name} loading="lazy" />
                                ) : (
                                  <EntryIcon type="file" name={entry.name} size={36} />
                                )}
                                <span className="gd-ext-pill">{entry.download_blocked ? "blocked" : ext}</span>
                              </div>
                              <div className="gd-file-body">
                                <span className="gd-file-title" title={entry.name}>{entry.name}</span>
                                <span className="gd-file-sub">
                                  <span>{formatBytes(entry.size)}</span>
                                  <span>{entry.mtime ? formatLocalDateTime(entry.mtime).split(",")[0] : "—"}</span>
                                </span>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </>
                  )}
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
                        <th className="col-actions">Actions</th>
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
                              else void openPreview(entry, rel);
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
                                <button
                                  type="button"
                                  className="fe-entry-btn"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void openPreview(entry, rel);
                                  }}
                                >
                                  <EntryIcon type="file" name={entry.name} />
                                  <span>
                                    {entry.name}
                                    {entry.is_symlink ? <span className="muted"> (link)</span> : null}
                                  </span>
                                </button>
                              )}
                            </td>
                            <td>{entry.type === "file" ? formatBytes(entry.size) : "—"}</td>
                            <td>{when}</td>
                            <td>
                              <code className="fs-mode">{entry.mode || "—"}</code>
                            </td>
                            <td className="fs-actions" style={{ display: "flex", gap: 6, justifyContent: "flex-end" }}>
                              {entry.type === "file" ? (
                                entry.download_blocked ? (
                                  <span className="muted">Blocked</span>
                                ) : (
                                  <>
                                    <button
                                      type="button"
                                      className="sec-btn-outline"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        void openPreview(entry, rel);
                                      }}
                                    >
                                      Preview
                                    </button>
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
                                  </>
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
                <span>Double-click any file for live preview · Double-click folders to open</span>
              </div>
            </section>

            {showInspector && (
              <aside className="gd-inspector" aria-label="File details">
                {!selectedEntry ? (
                  <div style={{ textAlign: "center", padding: "24px 8px", color: "var(--muted)" }}>
                    <EntryIcon type="dir" size={32} />
                    <p style={{ margin: "10px 0 0", fontSize: "0.86rem" }}>
                      Select a file or folder to inspect metadata, copy its path, or open live preview.
                    </p>
                  </div>
                ) : (
                  <div style={{ display: "grid", gap: 12 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                      <EntryIcon type={selectedEntry.type} name={selectedEntry.name} size={28} />
                      <div style={{ minWidth: 0 }}>
                        <strong style={{ display: "block", wordBreak: "break-word" }}>{selectedEntry.name}</strong>
                        <small style={{ color: "var(--muted)" }}>
                          {selectedEntry.type === "dir" ? "Folder" : `${extOf(selectedEntry.name).toUpperCase() || "File"}`}
                        </small>
                      </div>
                    </div>

                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {selectedEntry.type === "dir" ? (
                        <button type="button" className="btn" onClick={() => openDir(selectedEntry.name)}>
                          Open folder
                        </button>
                      ) : !selectedEntry.download_blocked ? (
                        <>
                          <button
                            type="button"
                            className="btn"
                            onClick={() => void openPreview(selectedEntry, joinRel(path, selectedEntry.name))}
                          >
                            Live preview
                          </button>
                          <button
                            type="button"
                            className="sec-btn-outline"
                            disabled={downloading === selectedEntry.name}
                            onClick={() => void downloadFile(joinRel(path, selectedEntry.name), selectedEntry.name)}
                          >
                            {downloading === selectedEntry.name ? "…" : "Download"}
                          </button>
                        </>
                      ) : (
                        <span className="badge suspended">Access blocked</span>
                      )}
                      <button
                        type="button"
                        className="sec-btn-outline"
                        onClick={() => {
                          const abs = `${listing?.absolute?.replace(/\/$/, "") || ""}/${selectedEntry.name}`;
                          copyText(abs, "Path copied");
                        }}
                      >
                        Copy path
                      </button>
                    </div>

                    {copiedNotice && <small style={{ color: "var(--accent)", fontWeight: 600 }}>{copiedNotice}</small>}

                    <div style={{ borderTop: "1px solid var(--border)", paddingTop: 10, display: "grid", gap: 8, fontSize: "0.84rem" }}>
                      <div>
                        <small style={{ color: "var(--muted)", display: "block" }}>Size</small>
                        <strong>{selectedEntry.type === "file" ? formatBytes(selectedEntry.size) : "—"}</strong>
                      </div>
                      <div>
                        <small style={{ color: "var(--muted)", display: "block" }}>Modified</small>
                        <strong>{selectedEntry.mtime ? formatLocalDateTime(selectedEntry.mtime) : "—"}</strong>
                      </div>
                      <div>
                        <small style={{ color: "var(--muted)", display: "block" }}>Permissions</small>
                        <code>{selectedEntry.mode || "—"}</code>
                      </div>
                      {selectedEntry.is_symlink && (
                        <div>
                          <small style={{ color: "var(--muted)", display: "block" }}>Symlink</small>
                          <strong>Yes</strong>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </aside>
            )}
          </div>

          <p className="muted" style={{ marginTop: 12 }}>
            <Link to="/admin/security?tab=events">Security &amp; Audit</Link> records every list, preview, and download.
          </p>
        </div>
      </div>

      {previewTarget && (
        <div
          className="gd-preview-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={`Preview ${previewTarget.entry.name}`}
          onClick={() => setPreviewTarget(null)}
        >
          <div className="gd-preview-modal" onClick={(e) => e.stopPropagation()}>
            <div className="gd-preview-head">
              <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                <EntryIcon type="file" name={previewTarget.entry.name} size={20} />
                <div style={{ minWidth: 0 }}>
                  <strong style={{ display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {previewTarget.entry.name}
                  </strong>
                  <small style={{ color: "var(--muted)" }}>
                    {formatBytes(previewData?.size ?? previewTarget.entry.size)}
                    {previewData?.mime ? ` · ${previewData.mime}` : ""}
                    {previewData?.truncated ? " · Showing first 256 KB" : ""}
                  </small>
                </div>
              </div>

              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                {previewData?.kind === "text" && (
                  <>
                    <button type="button" className="sec-btn-outline" onClick={() => setWrapLines((w) => !w)}>
                      {wrapLines ? "No wrap" : "Wrap lines"}
                    </button>
                    {extOf(previewTarget.entry.name) === "json" && (
                      <button type="button" className="sec-btn-outline" onClick={() => setPrettyJson((p) => !p)}>
                        {prettyJson ? "Raw JSON" : "Pretty JSON"}
                      </button>
                    )}
                    <button type="button" className="sec-btn-outline" onClick={() => copyText(renderedPreviewText, "Copied!")}>
                      {copiedNotice || "Copy"}
                    </button>
                  </>
                )}
                {!previewTarget.entry.download_blocked && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void downloadFile(previewTarget.relPath, previewTarget.entry.name)}
                  >
                    Download
                  </button>
                )}
                <button type="button" className="sec-btn-outline" onClick={() => setPreviewTarget(null)}>
                  Close
                </button>
              </div>
            </div>

            <div className="gd-preview-body">
              {previewLoading ? (
                <div style={{ padding: 32, margin: "auto" }}>
                  <LoadingMark label="Loading preview…" />
                </div>
              ) : previewError ? (
                <div style={{ padding: 32, margin: "auto", textAlign: "center" }}>
                  <p style={{ color: "#fca5a5", marginBottom: 12 }}>{previewError}</p>
                </div>
              ) : previewData?.kind === "image" ? (
                <div className="gd-preview-media">
                  <img
                    src={`/admin/fs/raw?${new URLSearchParams({ root, path: previewTarget.relPath }).toString()}`}
                    alt={previewTarget.entry.name}
                  />
                </div>
              ) : previewData?.kind === "pdf" ? (
                <div className="gd-preview-media">
                  <iframe
                    title={previewTarget.entry.name}
                    src={`/admin/fs/raw?${new URLSearchParams({ root, path: previewTarget.relPath }).toString()}`}
                  />
                </div>
              ) : previewData?.kind === "text" ? (
                <pre className={`gd-preview-code ${wrapLines ? "wrap" : ""}`}>
                  {renderedPreviewText || "(Empty file)"}
                </pre>
              ) : (
                <div style={{ padding: 32, margin: "auto", textAlign: "center" }}>
                  <p style={{ marginBottom: 12 }}>Binary file ({previewData?.mime || "application/octet-stream"}) cannot be previewed inline.</p>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void downloadFile(previewTarget.relPath, previewTarget.entry.name)}
                  >
                    Download file
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </main>
  );
}
