import { useEffect, useState } from "react";
import { Link, useNavigate, useOutletContext, useParams } from "react-router-dom";
import {
  RiArrowLeftSLine,
  RiCheckLine,
  RiCloseLine,
  RiFolderShield2Line,
  RiGithubFill,
  RiShieldCheckLine,
  RiTeamLine,
} from "@remixicon/react";
import { LoadingMark } from "../components/LoadingMark";
import { BuiButton, BuiButtonLink } from "../components/boardui/Button";
import { Chip, StatusDot } from "../components/boardui/Chip";
import { BuiPageHeader } from "../components/boardui/MarketingWidgets";
import { api } from "../lib/api";
import { avatarUrl } from "../lib/avatars";
import { formatLocalDateTime } from "../lib/time";
import type { PendingInviteItem } from "../lib/workspace";

type ShellContext = { onOpenMobileNav?: () => void };

function roleDescription(role: string): { label: string; summary: string; permissions: string[] } {
  const key = (role || "developer").toLowerCase();
  if (key === "security_lead") {
    return {
      label: "Security Lead",
      summary: "Can configure scans, review & approve suppressions, invite developers/auditors, and open fix PRs.",
      permissions: [
        "Run manual & multi-branch scans across repository refs",
        "Approve or reject two-person suppression requests",
        "Configure scan depth, schedules, and DAST/SLA rules",
        "Open GitHub remediation Pull Requests",
      ],
    };
  }
  if (key === "auditor") {
    return {
      label: "Auditor (Read-Only)",
      summary: "Read-only governance view across scans, findings, SBOMs, and compliance certificates.",
      permissions: [
        "View scan history, risk matrices, and finding evidence",
        "Inspect CycloneDX SBOM & OWASP / SOC 2 / ISO 27001 readiness",
        "Export compliance certificates and SARIF / JSON reports",
        "Cannot trigger scans, modify settings, or suppress findings",
      ],
    };
  }
  return {
    label: "Developer",
    summary: "Standard collaborator role for scanning branches, triaging vulnerabilities, and creating fix PRs.",
    permissions: [
      "Run security scans on single or multiple branches",
      "Inspect findings and open remediation Pull Requests on GitHub",
      "Triage issues and submit suppression requests for review",
    ],
  };
}

/** Dedicated Project Invitation Confirmation Page (`/user/invites/:projectId`). */
export function UserInvitePage() {
  const { projectId } = useParams<{ projectId: string }>();
  const navigate = useNavigate();
  const outlet = useOutletContext<ShellContext>();
  const [invite, setInvite] = useState<PendingInviteItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<"accepted" | "declined" | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!projectId) return;
    let active = true;
    setLoading(true);
    setError(null);
    api<{ invite: PendingInviteItem }>(`/workspace/projects/${projectId}/invite`)
      .then((res) => {
        if (active) setInvite(res.invite);
      })
      .catch((err: Error) => {
        if (active) setError(err.message || "Invitation not found.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [projectId]);

  async function respond(decision: "accepted" | "declined") {
    if (!projectId) return;
    setBusy(decision);
    setError(null);
    try {
      await api(`/workspace/projects/${projectId}/members/respond`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      setInvite((prev) =>
        prev ? { ...prev, invite_status: decision, responded_at: new Date().toISOString() } : prev,
      );
      window.dispatchEvent(new CustomEvent("veritas:notifications-changed"));
    } catch (err) {
      setError((err as Error).message || "Could not submit your response.");
    } finally {
      setBusy(null);
    }
  }

  if (loading) {
    return (
      <main id="main-content" className="min-w-0 flex-1 bg-background-full px-4 py-6 sm:px-6 lg:px-8">
        <LoadingMark fullPage label="Loading project invitation…" />
      </main>
    );
  }

  if (error || !invite) {
    return (
      <main id="main-content" className="min-w-0 flex-1 bg-background-full px-4 py-6 sm:px-6 lg:px-8">
        <div className="projects-wrap flex flex-col gap-4">
          <div className="notice error !m-0" role="alert">
            {error || "Invitation is no longer available."}
          </div>
          <BuiButtonLink to="/user/notifications" variant="secondary" leadingIcon={RiArrowLeftSLine}>
            Back to notifications
          </BuiButtonLink>
        </div>
      </main>
    );
  }

  const roleInfo = roleDescription(invite.role);
  const status = (invite.invite_status || "pending").toLowerCase();
  const isPending = status === "pending";

  return (
    <main id="main-content" className="min-w-0 flex-1 bg-background-full px-4 py-6 sm:px-6 lg:px-8">
      <div className="projects-wrap flex max-w-3xl flex-col gap-5">
        <BuiPageHeader
          breadcrumbs={[
            { label: "Notifications", to: "/user/notifications" },
            { label: invite.project_name },
          ]}
          title="Project invitation"
          subtitle="Review project details and your assigned RBAC role before confirming access."
          onOpenMobileNav={outlet?.onOpenMobileNav}
        />

        <section className="overflow-hidden rounded-2xl border border-border-table bg-background-primary-default shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-separator-border bg-background-secondary-default px-5 py-4">
            <div className="flex items-center gap-3">
              <span className="flex size-10 items-center justify-center rounded-xl border border-separator-border bg-background-primary-default text-accent-500">
                <RiFolderShield2Line className="size-5" aria-hidden />
              </span>
              <div>
                <h2 className="m-0 text-title-3-semibold text-text-primary">{invite.project_name}</h2>
                {invite.github_repo_full_name ? (
                  <span className="inline-flex items-center gap-1 text-caption-1-medium text-text-secondary">
                    <RiGithubFill className="size-3.5" aria-hidden />
                    {invite.github_repo_full_name}
                  </span>
                ) : (
                  <span className="text-caption-1-regular text-text-tertiary">VERITAS workspace project</span>
                )}
              </div>
            </div>

            <StatusDot
              tone={status === "accepted" ? "green" : status === "declined" ? "rose" : "yellow"}
              label={status === "accepted" ? "Accepted" : status === "declined" ? "Declined" : "Pending confirmation"}
            />
          </div>

          <div className="flex flex-col gap-5 p-5">
            {invite.project_description ? (
              <p className="m-0 text-body-2-regular text-text-secondary">{invite.project_description}</p>
            ) : null}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex items-center gap-3 rounded-xl border border-separator-border bg-background-secondary-default/45 p-3.5">
                {invite.inviter?.avatar ? (
                  <img
                    src={avatarUrl(invite.inviter.avatar)}
                    alt=""
                    className="size-10 shrink-0 rounded-full object-cover"
                  />
                ) : (
                  <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-background-tertiary-default">
                    <RiTeamLine className="size-5 text-text-secondary" aria-hidden />
                  </span>
                )}
                <div className="min-w-0">
                  <span className="block text-caption-1-medium text-text-tertiary">Invited by</span>
                  <span className="block truncate text-body-2-semibold text-text-primary">
                    {invite.inviter?.display_name || "Project Owner"}
                  </span>
                  {invite.inviter?.username ? (
                    <span className="block truncate text-caption-1-regular text-text-secondary">
                      @{invite.inviter.username}
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="flex items-start gap-3 rounded-xl border border-separator-border bg-background-secondary-default/45 p-3.5">
                <span className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-separator-border bg-background-primary-default text-accent-500">
                  <RiShieldCheckLine className="size-5" aria-hidden />
                </span>
                <div className="min-w-0">
                  <span className="block text-caption-1-medium text-text-tertiary">Assigned role</span>
                  <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                    <Chip variant="bold" color={invite.role === "security_lead" ? "purple" : invite.role === "auditor" ? "neutral" : "blue"}>
                      {roleInfo.label}
                    </Chip>
                  </div>
                  {invite.invited_at ? (
                    <span className="mt-1 block text-[11px] text-text-tertiary">
                      Invited {formatLocalDateTime(invite.invited_at)}
                    </span>
                  ) : null}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-separator-border bg-background-secondary-default/25 p-4">
              <p className="m-0 text-body-2-semibold text-text-primary">Role access scope</p>
              <p className="m-0 mt-1 text-caption-1-regular text-text-secondary">{roleInfo.summary}</p>
              <ul className="m-0 mt-2.5 flex flex-col gap-1.5 pl-4 text-caption-1-regular text-text-secondary">
                {roleInfo.permissions.map((perm) => (
                  <li key={perm}>{perm}</li>
                ))}
              </ul>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-separator-border pt-4">
              <Link
                to="/user/notifications"
                className="inline-flex items-center gap-1 text-body-2-medium text-text-secondary no-underline hover:text-text-primary"
              >
                <RiArrowLeftSLine className="size-4" aria-hidden />
                <span>Back to notifications</span>
              </Link>

              {isPending ? (
                <div className="flex flex-wrap items-center gap-2.5">
                  <BuiButton
                    type="button"
                    variant="secondary"
                    leadingIcon={RiCloseLine}
                    disabled={busy !== null}
                    onClick={() => void respond("declined")}
                  >
                    {busy === "declined" ? "Denying…" : "Deny invitation"}
                  </BuiButton>
                  <BuiButton
                    type="button"
                    variant="primary"
                    leadingIcon={RiCheckLine}
                    disabled={busy !== null}
                    onClick={() => void respond("accepted")}
                  >
                    {busy === "accepted" ? "Confirming…" : "Confirm & join project"}
                  </BuiButton>
                </div>
              ) : status === "accepted" ? (
                <BuiButton
                  type="button"
                  variant="primary"
                  onClick={() => navigate(`/user/projects/${invite.project_id}`)}
                >
                  Open project workspace
                </BuiButton>
              ) : (
                <Chip variant="bold" color="rose">
                  Invitation declined
                </Chip>
              )}
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}
