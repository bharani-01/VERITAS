import { useCallback, useEffect, useMemo, useState } from "react";
import {
  RiArrowLeftLine,
  RiArrowRightLine,
  RiArrowUpLine,
  RiDownloadLine,
  RiEyeLine,
  RiFileCodeLine,
  RiFolder2Line,
  RiHardDrive2Line,
  RiHome2Line,
  RiImageLine,
  RiRefreshLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  CodeViewer,
  CopyButton,
  DataTableCard,
  EmptyState,
  Modal,
  PageHeader,
  PageLoader,
  Panel,
  SearchField,
  Tabs,
  useToast,
} from "@/design-system";
import { api } from "@/lib/api";
import { useDocumentTitle } from "@/lib/documentTitle";
import { formatLocalDateTime } from "@/lib/time";
import { cx } from "@/utils/cx";

type Mount = {
  mountpoint: string;
  source?: string;
  fstype?: string;
  total_bytes?: number;
  used_bytes?: number;
  free_bytes?: number;
  pct_used?: number;
};

type FsEntry = {
  name: string;
  type: "dir" | "file" | string;
  size?: number | null;
  mtime?: string | null;
  mode?: string | null;
  is_symlink?: boolean;
  download_blocked?: boolean;
};

type ListResponse = {
  root: string;
  path: string;
  absolute: string;
  breadcrumbs: Array<{ name: string; path: string }>;
  entries: FsEntry[];
  total: number;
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
const LOG_EXTS = new Set(["log", "txt", "json", "yml", "yaml", "csv", "md"]);

function extOf(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx >= 0 ? name.slice(idx + 1).toLowerCase() : "";
}

function joinRel(base: string, seg: string): string {
  return base ? `${base.replace(/\/+$/, "")}/${seg}` : seg;
}

function formatBytes(n?: number | null): string {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = n / 1024;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u += 1;
  }
  return `${val.toFixed(1)} ${units[u]}`;
}

/** Audited read-only host & scan artifact file explorer for administrators. */
export function AdminFilesPage() {
  useDocumentTitle("File Manager · VERITAS Admin");
  const { push } = useToast();

  const [mounts, setMounts] = useState<Mount[]>([]);
  const [root, setRoot] = useState("");
  const [path, setPath] = useState("");
  const [history, setHistory] = useState<string[]>([""]);
  const [histIdx, setHistIdx] = useState(0);
  const [listing, setListing] = useState<ListResponse | null>(null);
  const [loadingMounts, setLoadingMounts] = useState(true);
  const [loadingList, setLoadingList] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [filterText, setFilterText] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | "dirs" | "files" | "images" | "logs">("all");
  const [downloading, setDownloading] = useState<string | null>(null);

  const [previewTarget, setPreviewTarget] = useState<{ entry: FsEntry; relPath: string } | null>(null);
  const [previewData, setPreviewData] = useState<PreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [prettyJson, setPrettyJson] = useState(false);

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
    async (nextRoot: string, nextPath: string, pushHist = true) => {
      if (!nextRoot) return;
      setLoadingList(true);
      setError(null);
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
        if (pushHist) {
          setHistory((prev) => [...prev.slice(0, histIdx + 1), resolved]);
          setHistIdx((prev) => prev + 1);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Unable to browse directory.");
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
        setPreviewError("Preview and download of secret/sensitive files are blocked by security policy.");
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
        throw new Error((data as { detail?: string }).detail || "Download failed.");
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
      push(`Downloaded ${name}`, "success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed.");
    } finally {
      setDownloading(null);
    }
  }

  const visibleEntries = useMemo(() => {
    const raw = listing?.entries || [];
    const q = filterText.trim().toLowerCase();
    return raw.filter((e) => {
      if (q && !e.name.toLowerCase().includes(q)) return false;
      if (typeFilter === "dirs") return e.type === "dir";
      if (typeFilter === "files") return e.type === "file";
      if (typeFilter === "images") return e.type === "file" && IMAGE_EXTS.has(extOf(e.name));
      if (typeFilter === "logs") return e.type === "file" && LOG_EXTS.has(extOf(e.name));
      return true;
    });
  }, [listing?.entries, filterText, typeFilter]);

  const renderedContent = useMemo(() => {
    if (!previewData?.content) return "";
    if (!prettyJson) return previewData.content;
    try {
      return JSON.stringify(JSON.parse(previewData.content), null, 2);
    } catch {
      return previewData.content;
    }
  }, [previewData?.content, prettyJson]);

  return (
    <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title="Host File Explorer"
        subtitle="Audited, read-only filesystem browser with secret-file exclusion."
        actions={
          <Button type="button" variant="secondary" leadingIcon={RiRefreshLine} onClick={() => void loadMounts()}>
            Refresh mounts
          </Button>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      {/* Mount Cards */}
      {loadingMounts ? (
        <PageLoader label="Scanning host disk mounts…" />
      ) : (
        <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-label="Disk mounts">
          {mounts.map((m) => {
            const active = root === m.mountpoint;
            return (
              <button
                key={m.mountpoint}
                type="button"
                onClick={() => setRoot(m.mountpoint)}
                className={cx(
                  "flex cursor-pointer items-center justify-between gap-3 rounded-[8px] border p-3.5 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                  active
                    ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)]"
                    : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--border-control)]",
                )}
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <span className="flex size-8 shrink-0 items-center justify-center rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-accent)]">
                    <RiHardDrive2Line className="size-4" aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <span className="block truncate font-mono text-[13px] font-bold text-[var(--text-primary)]">
                      {m.mountpoint}
                    </span>
                    <span className="text-[11.5px] text-[var(--text-muted)]">
                      {m.fstype || "volume"}
                      {m.total_bytes ? ` · ${formatBytes(m.free_bytes)} free` : ""}
                    </span>
                  </div>
                </div>
                {typeof m.pct_used === "number" ? (
                  <Badge size="sm" tone={m.pct_used > 85 ? "critical" : "neutral"} mono>
                    {Math.round(m.pct_used)}%
                  </Badge>
                ) : null}
              </button>
            );
          })}
        </section>
      )}

      {/* Navigation & Breadcrumbs Toolbar */}
      <Panel className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              variant="secondary"
              size="xs"
              iconOnly
              leadingIcon={RiArrowLeftLine}
              aria-label="Back"
              disabled={histIdx <= 0}
              onClick={() => {
                const idx = histIdx - 1;
                setHistIdx(idx);
                void loadList(root, history[idx], false);
              }}
            />
            <Button
              type="button"
              variant="secondary"
              size="xs"
              iconOnly
              leadingIcon={RiArrowRightLine}
              aria-label="Forward"
              disabled={histIdx >= history.length - 1}
              onClick={() => {
                const idx = histIdx + 1;
                setHistIdx(idx);
                void loadList(root, history[idx], false);
              }}
            />
            <Button
              type="button"
              variant="secondary"
              size="xs"
              iconOnly
              leadingIcon={RiArrowUpLine}
              aria-label="Up directory"
              disabled={!path}
              onClick={() => {
                const parts = path.split("/").filter(Boolean);
                parts.pop();
                void loadList(root, parts.join("/"), true);
              }}
            />
            <Button
              type="button"
              variant="secondary"
              size="xs"
              iconOnly
              leadingIcon={RiHome2Line}
              aria-label="Mount root"
              onClick={() => void loadList(root, "", true)}
            />

            <div className="ml-2 flex flex-wrap items-center gap-1 font-mono text-[12px]">
              <button
                type="button"
                onClick={() => void loadList(root, "", true)}
                className="cursor-pointer rounded-[4px] bg-[var(--bg-subtle)] px-2 py-0.5 font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
              >
                {root || "/"}
              </button>
              {(listing?.breadcrumbs || []).map((c) => (
                <span key={c.path} className="inline-flex items-center gap-1">
                  <span className="text-[var(--text-muted)]">/</span>
                  <button
                    type="button"
                    onClick={() => void loadList(root, c.path, true)}
                    className="cursor-pointer rounded-[4px] px-1.5 py-0.5 text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
                  >
                    {c.name}
                  </button>
                </span>
              ))}
            </div>
          </div>

          {listing?.absolute ? <CopyButton value={listing.absolute} label="Copy full path" /> : null}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <Tabs
            size="sm"
            ariaLabel="Filter file entries"
            value={typeFilter}
            onChange={setTypeFilter}
            items={[
              { id: "all", label: "All" },
              { id: "dirs", label: "Folders" },
              { id: "files", label: "Files" },
              { id: "images", label: "Images" },
              { id: "logs", label: "Logs & Config" },
            ]}
          />
          <SearchField
            value={filterText}
            onChange={setFilterText}
            placeholder="Filter entries…"
            className="w-full sm:w-60"
          />
        </div>
      </Panel>

      <DataTableCard
        kicker={listing?.absolute || root || "Directory"}
        title={`${visibleEntries.length} visible items`}
      >
        {loadingList ? (
          <PageLoader label="Reading directory…" />
        ) : visibleEntries.length === 0 ? (
          <div className="p-4">
            <EmptyState title="Empty or filtered directory" description="No entries match your active filters." />
          </div>
        ) : (
          <table className="v-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Size</th>
                <th className="hidden md:table-cell">Permissions</th>
                <th className="hidden sm:table-cell">Modified</th>
                <th className="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {visibleEntries.map((entry) => {
                const relPath = joinRel(path, entry.name);
                const isDir = entry.type === "dir";
                const isImg = !isDir && IMAGE_EXTS.has(extOf(entry.name));
                return (
                  <tr
                    key={entry.name}
                    onClick={() => void openPreview(entry, relPath)}
                    className="cursor-pointer transition-colors hover:bg-[var(--bg-subtle)]/65"
                  >
                    <td>
                      <div className="flex items-center gap-2">
                        {isDir ? (
                          <RiFolder2Line className="size-4 shrink-0 text-[var(--text-accent)]" aria-hidden="true" />
                        ) : isImg ? (
                          <RiImageLine className="size-4 shrink-0 text-[var(--status-ai-ink)]" aria-hidden="true" />
                        ) : (
                          <RiFileCodeLine className="size-4 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
                        )}
                        <span className="font-mono text-[12.5px] font-semibold text-[var(--text-primary)]">
                          {entry.name}
                        </span>
                        {entry.download_blocked ? (
                          <Badge size="sm" tone="critical">Protected</Badge>
                        ) : null}
                      </div>
                    </td>
                    <td className="font-mono text-[12px] text-[var(--text-secondary)] tabular-nums">
                      {isDir ? "—" : formatBytes(entry.size)}
                    </td>
                    <td className="hidden md:table-cell font-mono text-[11.5px] text-[var(--text-muted)]">
                      {entry.mode || "—"}
                    </td>
                    <td className="hidden sm:table-cell text-[12px] text-[var(--text-muted)]">
                      {entry.mtime ? formatLocalDateTime(entry.mtime) : "—"}
                    </td>
                    <td className="text-right" onClick={(e) => e.stopPropagation()}>
                      {!isDir ? (
                        <div className="inline-flex items-center justify-end gap-1">
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            leadingIcon={RiEyeLine}
                            onClick={() => void openPreview(entry, relPath)}
                          >
                            Preview
                          </Button>
                          {!entry.download_blocked ? (
                            <Button
                              type="button"
                              variant="secondary"
                              size="xs"
                              leadingIcon={RiDownloadLine}
                              loading={downloading === entry.name}
                              onClick={() => void downloadFile(relPath, entry.name)}
                            >
                              Download
                            </Button>
                          ) : null}
                        </div>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </DataTableCard>

      {/* File Preview Modal */}
      <Modal
        open={Boolean(previewTarget)}
        onOpenChange={(open) => {
          if (!open) setPreviewTarget(null);
        }}
        title={previewTarget?.entry.name || "File preview"}
        subtitle={previewTarget?.relPath}
        size="xl"
        footer={
          previewTarget ? (
            <>
              {previewData?.kind === "text" && previewTarget.entry.name.endsWith(".json") ? (
                <Button type="button" variant="secondary" size="sm" onClick={() => setPrettyJson((v) => !v)}>
                  {prettyJson ? "Raw text" : "Format JSON"}
                </Button>
              ) : null}
              {!previewTarget.entry.download_blocked ? (
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  leadingIcon={RiDownloadLine}
                  loading={downloading === previewTarget.entry.name}
                  onClick={() => void downloadFile(previewTarget.relPath, previewTarget.entry.name)}
                >
                  Download
                </Button>
              ) : null}
            </>
          ) : undefined
        }
      >
        {previewLoading ? (
          <PageLoader label="Loading safe file preview…" />
        ) : previewError ? (
          <AlertBanner tone="error">{previewError}</AlertBanner>
        ) : previewData?.kind === "image" && previewTarget ? (
          <div className="flex justify-center rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4">
            <img
              src={`/admin/fs/raw?${new URLSearchParams({ root, path: previewTarget.relPath }).toString()}`}
              alt={previewTarget.entry.name}
              className="max-h-[70vh] max-w-full rounded-[6px] object-contain"
            />
          </div>
        ) : previewData?.kind === "pdf" && previewTarget ? (
          <iframe
            title={previewTarget.entry.name}
            src={`/admin/fs/raw?${new URLSearchParams({ root, path: previewTarget.relPath }).toString()}`}
            className="h-[70vh] w-full rounded-[8px] border border-[var(--border-subtle)]"
          />
        ) : previewData?.kind === "text" ? (
          <div className="flex flex-col gap-2">
            {previewData.truncated ? (
              <AlertBanner tone="info">
                Preview truncated at 256 KB. Download the file for complete contents.
              </AlertBanner>
            ) : null}
            <CodeViewer code={renderedContent} title={previewData.name} />
          </div>
        ) : (
          <EmptyState
            title="Binary file preview unsupported"
            description="Download this artifact directly to inspect it locally."
          />
        )}
      </Modal>
    </main>
  );
}
