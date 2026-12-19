import { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { RiArrowLeftLine } from "@remixicon/react";
import { ScanReportModal } from "@/components/ScanReportModal";
import { AlertBanner, ButtonLink, PageLoader } from "@/design-system";
import { initialAiStreamState, reduceAiStreamState, type AiLiveStreamState } from "@/lib/aiStream";
import { api } from "@/lib/api";
import { useDocumentTitle } from "@/lib/documentTitle";
import { useWorkspaceWs } from "@/lib/useWorkspaceWs";
import type { Finding, Project, Scan } from "@/lib/workspace";

/** Full-page scan report with real-time WebSocket progress & AI token streaming. */
export function UserScanDetailPage() {
  const { projectId, scanId } = useParams();
  const navigate = useNavigate();

  const [project, setProject] = useState<Project | null>(null);
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [wsAiState, setWsAiState] = useState<AiLiveStreamState | null>(null);
  const [loading, setLoading] = useState(true);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useDocumentTitle(
    project && scan
      ? `${project.name} · ${scan.commit_short || scan.ref || "Scan"} · VERITAS`
      : "Scan Report · VERITAS",
  );

  const loadFindings = useCallback(async () => {
    if (!scanId) return;
    const fRes = await api<{ items: Finding[] }>(`/workspace/scans/${scanId}/findings`);
    setFindings(fRes.items || []);
  }, [scanId]);

  const loadAll = useCallback(async () => {
    if (!projectId || !scanId) return;
    setLoading(true);
    setError(null);
    try {
      const [projRes, scanRes, fRes] = await Promise.all([
        api<{ project: Project }>(`/workspace/projects/${projectId}`),
        api<{ scan: Scan }>(`/workspace/scans/${scanId}`),
        api<{ items: Finding[] }>(`/workspace/scans/${scanId}/findings`),
      ]);
      setProject(projRes.project);
      setScan(scanRes.scan);
      setFindings(fRes.items || []);
    } catch (err) {
      setError((err as Error).message || "Could not load scan report.");
    } finally {
      setLoading(false);
    }
  }, [projectId, scanId]);

  useEffect(() => {
    setWsAiState(null);
    void loadAll();
  }, [loadAll]);

  useWorkspaceWs(
    Boolean(scanId),
    (updatedScan) => {
      if (updatedScan.id !== scanId) return;
      setScan((prev) => (prev ? { ...prev, ...updatedScan } : updatedScan));
      if (updatedScan.status === "completed" || updatedScan.status === "failed" || updatedScan.status === "cancelled") {
        void loadFindings().catch(() => undefined);
      }
    },
    (ev) => {
      if (ev.scan_id !== scanId) return;
      setWsAiState((prev) => reduceAiStreamState(prev ?? initialAiStreamState(), ev));
      if (ev.type === "ai_summary_done") {
        void loadFindings().catch(() => undefined);
      }
    },
  );

  async function handleCancel() {
    if (!scanId || cancelBusy) return;
    setCancelBusy(true);
    try {
      const res = await api<{ scan: Scan }>(`/workspace/scans/${scanId}/cancel`, { method: "POST" });
      setScan((prev) => (prev ? { ...prev, ...res.scan } : res.scan));
    } catch (err) {
      setError((err as Error).message || "Could not request scan cancellation.");
    } finally {
      setCancelBusy(false);
    }
  }

  if (loading && !scan) {
    return <PageLoader label="Loading scan report & findings…" />;
  }

  if (error && !scan) {
    return (
      <main className="mx-auto flex w-full max-w-[1160px] flex-1 flex-col gap-4 px-4 py-6 sm:px-6">
        <AlertBanner tone="error">{error}</AlertBanner>
        <ButtonLink
          to={projectId ? `/user/projects/${projectId}` : "/user/projects"}
          variant="secondary"
          leadingIcon={RiArrowLeftLine}
        >
          Back to project
        </ButtonLink>
      </main>
    );
  }

  if (!scan) {
    return <PageLoader label="Loading scan…" />;
  }

  return (
    <ScanReportModal
      variant="page"
      scan={scan}
      findings={findings}
      projectName={project?.name}
      githubRepoFullName={project?.github_repo_full_name}
      loading={loading}
      cancelBusy={cancelBusy}
      wsAiState={wsAiState}
      onClose={() => navigate(projectId ? `/user/projects/${projectId}` : "/user/projects")}
      onShared={(updated) => setScan((prev) => (prev ? { ...prev, ...updated } : updated))}
      onScanUpdated={(updated) => setScan((prev) => (prev ? { ...prev, ...updated } : updated))}
      onFindingsChange={setFindings}
      onCancelScan={() => void handleCancel()}
    />
  );
}
