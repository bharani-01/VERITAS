import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RiCheckLine, RiExternalLinkLine, RiRefreshLine, RiRobot2Line } from "@remixicon/react";
import { cx } from "@/utils/cx";
import { api } from "../lib/api";
import { BuiButton, BuiButtonLink } from "./boardui/Button";
import { Chip, StatusDot } from "./boardui/Chip";

export type GitHubBotStatus = {
  configured: boolean;
  installed: boolean;
  installation_id?: number | null;
  account_login?: string | null;
  installation_url?: string | null;
  bot_name?: string | null;
  github_app_slug?: string | null;
  install_url?: string | null;
  repo_full_name?: string | null;
};

export interface GitHubBotInstallPromptProps {
  repoFullName?: string | null;
  projectId?: string | null;
  variant?: "banner" | "inline";
  onStatusChange?: (installed: boolean, status: GitHubBotStatus) => void;
  className?: string;
}

function safeGitHubUrl(raw?: string | null): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "https:" && parsed.hostname === "github.com") {
      return parsed.toString();
    }
  } catch {
    return null;
  }
  return null;
}

export function GitHubBotInstallPrompt({
  repoFullName,
  projectId,
  variant = "inline",
  onStatusChange,
  className,
}: GitHubBotInstallPromptProps) {
  const [status, setStatus] = useState<GitHubBotStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const awaitingInstallRef = useRef(false);
  const onStatusChangeRef = useRef(onStatusChange);
  onStatusChangeRef.current = onStatusChange;

  const queryString = useMemo(() => {
    const params = new URLSearchParams();
    if (projectId) params.set("project_id", projectId);
    if (repoFullName) params.set("repo", repoFullName);
    return params.toString();
  }, [projectId, repoFullName]);

  const checkStatus = useCallback(
    async ({ manual = false }: { manual?: boolean } = {}) => {
      if (!queryString) return;
      if (manual) {
        setVerifying(true);
        setFeedback(null);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const res = await api<GitHubBotStatus>(`/workspace/github/bot-status?${queryString}`);
        setStatus(res);
        onStatusChangeRef.current?.(Boolean(res.installed), res);
        if (res.installed) {
          awaitingInstallRef.current = false;
          if (manual) {
            setFeedback("Verified — GitHub App installation is active.");
          }
        } else if (manual) {
          const target = res.repo_full_name || repoFullName || "this repository";
          setFeedback(`Not detected on ${target} yet — select this repository on GitHub and click Verify.`);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not check GitHub App installation.");
      } finally {
        setLoading(false);
        setVerifying(false);
      }
    },
    [queryString, repoFullName],
  );

  useEffect(() => {
    setStatus(null);
    setFeedback(null);
    setError(null);
    awaitingInstallRef.current = false;
    if (!queryString) return;
    void checkStatus({ manual: false });
  }, [checkStatus, queryString]);

  useEffect(() => {
    function handleFocus() {
      if (!awaitingInstallRef.current) return;
      void checkStatus({ manual: true });
    }
    window.addEventListener("focus", handleFocus);
    return () => window.removeEventListener("focus", handleFocus);
  }, [checkStatus]);

  if (!queryString) return null;
  if (loading && !status) return null;
  if (status && !status.configured) return null;
  if (!status && error) {
    return (
      <div
        className={cx(
          "rounded-lg border border-separator-border bg-background-secondary-default/70 px-3 py-2 text-caption-1-regular text-text-secondary",
          className,
        )}
        role="status"
      >
        {error}
      </div>
    );
  }
  if (!status) return null;

  const botName = status.bot_name || "veritas-autofix[bot]";
  const slug = status.github_app_slug || "veritas-autofix";
  const displayRepo = status.repo_full_name || repoFullName || "this repository";
  const installUrl = safeGitHubUrl(status.install_url) || `https://github.com/apps/${encodeURIComponent(slug)}/installations/new`;
  const installationUrl = safeGitHubUrl(status.installation_url);
  const buttonSize = variant === "banner" ? "small" : "xs";

  if (status.installed) {
    return (
      <div
        className={cx(
          "flex flex-wrap items-center justify-between gap-2.5 border border-separator-border",
          variant === "banner"
            ? "rounded-xl bg-background-primary-default px-4 py-2.5 shadow-xs"
            : "rounded-lg bg-background-secondary-default/55 px-3 py-2",
          className,
        )}
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <StatusDot tone="green" label={`${botName} installed`} />
          <span className="truncate text-caption-1-regular text-text-secondary">
            Active on <span className="font-medium text-text-primary">{displayRepo}</span>
            {status.account_login ? ` · ${status.account_login}` : ""}
          </span>
          {feedback ? (
            <Chip variant="caption" color="lime" className="gap-1">
              <RiCheckLine className="size-3" aria-hidden />
              Verified
            </Chip>
          ) : null}
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          {installationUrl ? (
            <BuiButtonLink
              variant="ghost"
              size="xs"
              href={installationUrl}
              target="_blank"
              rel="noreferrer"
              trailingIcon={RiExternalLinkLine}
            >
              Configure
            </BuiButtonLink>
          ) : null}
          <BuiButton
            type="button"
            variant="ghost"
            size="xs"
            leadingIcon={RiRefreshLine}
            disabled={verifying}
            onClick={() => void checkStatus({ manual: true })}
          >
            {verifying ? "Checking…" : "Verify"}
          </BuiButton>
        </div>
      </div>
    );
  }

  return (
    <div
      className={cx(
        "flex flex-col gap-2 border border-separator-border",
        variant === "banner"
          ? "rounded-xl bg-background-primary-default px-4 py-3 shadow-xs"
          : "rounded-lg bg-background-secondary-default/75 px-3 py-2.5",
        className,
      )}
      role="region"
      aria-label="VERITAS AutoFix GitHub App installation"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-start gap-2.5">
          <span className="mt-0.5 inline-flex size-7 shrink-0 items-center justify-center rounded-lg bg-status-yellow-background text-status-yellow-text">
            <RiRobot2Line className="size-4" aria-hidden />
          </span>
          <div className="flex min-w-0 flex-col gap-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className={variant === "banner" ? "text-body-2-semibold text-text-primary" : "text-caption-1-semibold text-text-primary"}>
                Install {botName}
              </span>
              <Chip variant="caption" color="yellow">
                Not installed
              </Chip>
            </div>
            <p className="m-0 text-caption-1-regular text-text-secondary">
              Install on <code className="rounded bg-background-tertiary-default px-1 py-0.5 text-caption-1-medium text-text-primary">{displayRepo}</code> so fix PRs and verified commits attribute to <span className="font-medium text-text-primary">{botName}</span>.
            </p>
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <BuiButtonLink
            variant="primary"
            size={buttonSize}
            href={installUrl}
            target="_blank"
            rel="noreferrer"
            trailingIcon={RiExternalLinkLine}
            onClick={() => {
              awaitingInstallRef.current = true;
              setFeedback(null);
            }}
          >
            Install {slug}
          </BuiButtonLink>
          <BuiButton
            type="button"
            variant="secondary"
            size={buttonSize}
            leadingIcon={RiRefreshLine}
            disabled={verifying}
            onClick={() => void checkStatus({ manual: true })}
          >
            {verifying ? "Verifying…" : "Verify installation"}
          </BuiButton>
        </div>
      </div>

      {feedback || error ? (
        <p
          className={cx(
            "m-0 text-caption-1-regular",
            error ? "text-status-rose-text" : "text-text-secondary",
          )}
          role="status"
        >
          {error || feedback}
        </p>
      ) : null}
    </div>
  );
}
