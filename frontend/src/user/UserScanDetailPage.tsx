import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { LoadingMark } from "../components/LoadingMark";
import { ScanReportModal } from "../components/ScanReportModal";
import {
  initialAiStreamState,
  reduceAiStreamState,
  type AiLiveStreamState,
} from "../lib/aiStream";
import { api } from "../lib/api";
import { useDocumentTitle } from "../lib/documentTitle";
import { useWorkspaceWs } from "../lib/useWorkspaceWs";
import type { Finding, Project, Scan } from "../lib/workspace";

function isActive(status: string) {
  return status === "queued" || status === "running";
}

/** Full-page scan details (Render-style row click target). */
export function UserScanDetailPage() {
  const { projectId, scanId } = useParams();
  const navigate = useNavigate();
  const [project, setProject] = useState<Project | null>(null);
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingsLoading, setFindingsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [wsAiState, setWsAiState] = useState<AiLiveStreamState>(() => initialAiStreamState());

  useEffect(() => {
    setWsAiState(initialAiStreamState());
  }, [scanId]);

  const short = (scan?.commit_short || scan?.commit_sha || "").slice(0, 7);
  useDocumentTitle(project ? `${short || "Scan"} · ${project.name}` : "Scan details");

  useEffect(() => {
    if (!projectId || !scanId) return;
    let cancelled = false;
    setError(null);
    api<{ project: Project }>(`/workspace/projects/${projectId}`)
      .then((proj) => {
        if (!cancelled) setProject(proj.project);
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  useEffect(() => {
    if (!projectId || !scanId) return;
    let cancelled = false;

    async function refresh() {
      try {
        const scanRes = await api<{ scan: Scan }>(`/workspace/scans/${scanId}`);
        if (cancelled) return;
        if (scanRes.scan.project_id !== projectId) {
          setError("Scan not found in this project.");
          return;
        }
        setScan(scanRes.scan);
      } catch (err) {
        if (!cancelled) setError((err as Error).message);
      }
    }

    void refresh();
    return () => {
      cancelled = true;
    };
  }, [projectId, scanId]);

  useWorkspaceWs(
    Boolean(projectId && scanId),
    (updatedScan) => {
      if (updatedScan.id === scanId && updatedScan.project_id === projectId) {
        setScan(updatedScan);
      }
    },
    (aiEvent) => {
      if (aiEvent.scan_id !== scanId || aiEvent.project_id !== projectId) return;
      setWsAiState((prev) => reduceAiStreamState(prev, aiEvent));
      if (aiEvent.type === "ai_summary_done" && aiEvent.scan) {
        const doneScan = aiEvent.scan;
        setScan((prev) => (prev ? { ...prev, ...doneScan } : doneScan));
      }
    },
  );

  useEffect(() => {
    if (!scanId || !scan) return;
    const active = isActive(scan.status);
    if (active) {
      setFindings([]);
      setFindingsLoading(false);
      return;
    }
    if (scan.status !== "completed" && scan.status !== "succeeded" && scan.status !== "failed") {
      setFindings([]);
      setFindingsLoading(false);
      return;
    }

    let cancelled = false;
    setFindingsLoading(true);
    api<{ items: Finding[] }>(`/workspace/scans/${scanId}/findings`)
      .then((data) => {
        if (!cancelled) setFindings(data.items);
      })
      .catch(() => {
        if (!cancelled) setFindings([]);
      })
      .finally(() => {
        if (!cancelled) setFindingsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, scan?.status, scan?.id]);

  async function cancelScan() {
    if (!scanId || cancelBusy) return;
    setCancelBusy(true);
    try {
      await api(`/workspace/scans/${scanId}/cancel`, { method: "POST" });
      const scanRes = await api<{ scan: Scan }>(`/workspace/scans/${scanId}`);
      setScan(scanRes.scan);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setCancelBusy(false);
    }
  }

  if (error && !scan) {
    return (
      <main className="admin-main">
        <div className="notice error" role="alert">
          {error}
        </div>
        <Link to={projectId ? `/user/projects/${projectId}` : "/user/projects"}>Back to scans</Link>
      </main>
    );
  }

  if (!project || !scan) {
    return (
      <main className="admin-main">
        <LoadingMark label="Loading scan…" />
      </main>
    );
  }

  return (
    <ScanReportModal
      variant="page"
      scan={scan}
      findings={findings}
      findingsLoading={findingsLoading}
      projectName={project.name}
      githubRepoFullName={project.github_repo_full_name}
      onClose={() => navigate(`/user/projects/${projectId}`)}
      onShared={(updated) => setScan((prev) => (prev ? { ...prev, ...updated } : updated))}
      onScanUpdated={(updated) => setScan((prev) => (prev ? { ...prev, ...updated } : updated))}
      onFindingsChange={setFindings}
      wsAiState={wsAiState}
      onCancelScan={isActive(scan.status) ? () => void cancelScan() : undefined}
      cancelBusy={cancelBusy}
    />
  );
}
