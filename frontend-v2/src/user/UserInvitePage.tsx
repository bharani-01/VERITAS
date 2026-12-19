import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  RiArrowLeftLine,
  RiCheckLine,
  RiCloseLine,
  RiFolderShield2Line,
  RiGithubFill,
  RiShieldUserLine,
} from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  ButtonLink,
  ConfirmButton,
  EmptyState,
  PageHeader,
  PageLoader,
  Panel,
  StatusDot,
  useToast,
} from "@/design-system";
import { api } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { formatLocalDateTime } from "@/lib/time";
import type { PendingInviteItem } from "@/lib/workspace";

type InviteDetail = PendingInviteItem & {
  project_description?: string;
  responded_at?: string | null;
};

/** Invitation review screen letting a recipient verify inviter + role before accepting or declining. */
export function UserInvitePage() {
  useDocumentTitle("Project Invitation · VERITAS");
  const { projectId } = useParams<{ projectId: string }>();
  const navigate = useNavigate();
  const { push } = useToast();

  const [invite, setInvite] = useState<InviteDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!projectId) return;
    let active = true;
    setLoading(true);
    api<{ invite: InviteDetail }>(`/workspace/projects/${projectId}/invite`)
      .then((res) => {
        if (!active) return;
        setInvite(res.invite);
        setError(null);
      })
      .catch((err: Error) => {
        if (!active) return;
        setError(err.message || "Project invitation not found.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [projectId]);

  async function respond(decision: "accepted" | "declined") {
    if (!projectId || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/workspace/projects/${projectId}/members/respond`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed"));
      if (decision === "accepted") {
        push("Invitation accepted — workspace unlocked", "success");
        navigate(`/user/projects/${projectId}`, { replace: true });
      } else {
        push("Invitation declined", "info");
        navigate("/user/projects", { replace: true });
      }
    } catch (err) {
      setError((err as Error).message || "Could not record invitation response.");
      setBusy(false);
    }
  }

  if (loading) {
    return <PageLoader label="Loading invitation…" />;
  }

  if (!invite) {
    return (
      <main className="mx-auto flex w-full max-w-[780px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6">
        <AlertBanner tone="error">{error || "Project invitation not found."}</AlertBanner>
        <EmptyState
          icon={RiShieldUserLine}
          title="Invitation unavailable"
          description="This invitation may have been revoked or you may no longer belong to the workspace."
          action={
            <ButtonLink to="/user/projects" variant="secondary" leadingIcon={RiArrowLeftLine}>
              Return to projects
            </ButtonLink>
          }
        />
      </main>
    );
  }

  const pending = invite.invite_status === "pending";
  const inviterName = invite.inviter?.display_name || invite.inviter?.username || "Teammate";

  return (
    <main className="mx-auto flex w-full max-w-[780px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6">
      <PageHeader
        breadcrumbs={[
          { label: "Notifications", to: "/user/notifications" },
          { label: "Project Invitation" },
        ]}
        title="Workspace Collaboration Invite"
        subtitle="Review your granted RBAC role and repository details before responding."
        actions={
          <ButtonLink to="/user/notifications" variant="secondary" leadingIcon={RiArrowLeftLine}>
            Back to alerts
          </ButtonLink>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <Panel calibrated>
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
          <div className="flex items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-accent)]">
              <RiFolderShield2Line className="size-5" aria-hidden="true" />
            </span>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="m-0 text-[18px] font-bold text-[var(--text-primary)]">
                  {invite.project_name}
                </h2>
                <Badge tone="ai" className="capitalize">
                  {invite.role.replace(/_/g, " ")}
                </Badge>
              </div>
              {invite.github_repo_full_name ? (
                <div className="mt-1 inline-flex items-center gap-1.5 font-mono text-[12.5px] text-[var(--text-muted)]">
                  <RiGithubFill className="size-3.5" aria-hidden="true" />
                  <span>{invite.github_repo_full_name}</span>
                </div>
              ) : null}
            </div>
          </div>

          <StatusDot
            tone={pending ? "yellow" : invite.invite_status === "accepted" ? "green" : "neutral"}
            pulse={pending}
            label={invite.invite_status}
          />
        </div>

        <div className="mt-4 flex flex-col gap-3 text-[13.5px] text-[var(--text-secondary)]">
          {invite.project_description ? (
            <p className="m-0 leading-relaxed">{invite.project_description}</p>
          ) : (
            <p className="m-0 text-[var(--text-muted)]">
              Collaborators can review scan findings, suppression workflows, and SBOM telemetry scoped by role.
            </p>
          )}

          <div className="flex flex-wrap items-center gap-3 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/70 p-3">
            <img
              src={avatarUrl(invite.inviter?.avatar || "slate")}
              alt={inviterName}
              className="size-9 rounded-[6px] border border-[var(--border-subtle)] object-cover"
            />
            <div className="min-w-0 flex-1">
              <p className="m-0 text-[13px] font-semibold text-[var(--text-primary)]">
                Invited by {inviterName}
                {invite.inviter?.username ? (
                  <span className="ml-1.5 font-mono text-[12px] font-normal text-[var(--text-muted)]">
                    @{invite.inviter.username}
                  </span>
                ) : null}
              </p>
              <p className="m-0 text-[12px] text-[var(--text-muted)]">
                Sent {formatLocalDateTime(invite.invited_at)}
              </p>
            </div>
          </div>
        </div>

        <div className="mt-5 flex flex-wrap items-center justify-end gap-2.5 border-t border-[var(--border-subtle)] pt-4">
          {pending ? (
            <>
              <ConfirmButton
                variant="danger"
                confirmLabel="Confirm decline"
                loading={busy}
                onConfirm={() => void respond("declined")}
              >
                <RiCloseLine className="size-4" aria-hidden="true" />
                Decline invite
              </ConfirmButton>
              <Button
                type="button"
                variant="primary"
                leadingIcon={RiCheckLine}
                loading={busy}
                onClick={() => void respond("accepted")}
              >
                Accept &amp; open workspace
              </Button>
            </>
          ) : invite.invite_status === "accepted" ? (
            <Link to={`/user/projects/${invite.project_id}`} className="ss-btn ss-btn--primary ss-btn--md no-underline">
              Open project workspace
            </Link>
          ) : (
            <ButtonLink to="/user/projects" variant="secondary">
              Back to projects
            </ButtonLink>
          )}
        </div>
      </Panel>
    </main>
  );
}
