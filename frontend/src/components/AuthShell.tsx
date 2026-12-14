import { Link } from "react-router-dom";
import { RiGitRepositoryLine, RiPulseLine, RiShieldCheckLine } from "@remixicon/react";
import { BrandLockup } from "./BrandMark";
import { Chip } from "./boardui/Chip";
import { ThemeToggle } from "./boardui/ThemeToggle";

type AuthShellProps = {
  title: string;
  lede: string;
  eyebrow: string;
  children: React.ReactNode;
};

const SECURITY_PILLARS = [
  {
    icon: RiShieldCheckLine,
    title: "Multi-engine security analysis",
    detail: "Secrets, SCA, SAST, DAST & EPSS/KEV correlation",
    badge: "Active",
    badgeColor: "lime" as const,
  },
  {
    icon: RiGitRepositoryLine,
    title: "Repository & push automation",
    detail: "Scoped branch scans, SBOM export & remediation PRs",
    badge: "GitHub",
    badgeColor: "blue" as const,
  },
  {
    icon: RiPulseLine,
    title: "Governed identity & audit",
    detail: "Email verification, admin approval & full telemetry",
    badge: "RBAC",
    badgeColor: "purple" as const,
  },
];

export function AuthShell({ title, lede, eyebrow, children }: AuthShellProps) {
  return (
    <main className="auth-shell min-h-screen w-full bg-background-canvas text-text-primary p-3 sm:p-5 lg:p-6 grid grid-cols-1 lg:grid-cols-[minmax(360px,460px)_1fr] gap-4 lg:gap-6 items-stretch">
      <section className="brand-pane order-2 lg:order-1 flex flex-col justify-between gap-6 rounded-3xl bg-background-secondary-default p-6 sm:p-8 shadow-sidebar border border-border-table/60">
        <div className="flex items-center justify-between gap-3">
          <div className="brand brand-lockup-wrap inline-flex items-center rounded-2xl bg-white px-3.5 py-2 shadow-card border border-neutral-200/80">
            <BrandLockup />
          </div>
          <ThemeToggle appearance="segmented" />
        </div>

        <div className="brand-copy flex flex-col gap-3 max-w-[380px]">
          <div className="w-fit">
            <Chip variant="caption" color="blue">
              VERITAS Security Workspace
            </Chip>
          </div>
          <h1 className="m-0 text-title-1-medium sm:text-display-4-medium tracking-tight text-text-primary">
            Trusted access, before anything else.
          </h1>
          <p className="m-0 text-body-regular text-text-secondary">
            Accounts are verified and approved before entering the security workspace, protecting repositories, findings, and compliance telemetry.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-2.5">
          {SECURITY_PILLARS.map((pillar) => {
            const Icon = pillar.icon;
            return (
              <div
                key={pillar.title}
                className="flex items-start gap-3 rounded-2xl bg-stat-card-icon-background p-3.5 shadow-card border border-border-table/60"
              >
                <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-xl bg-background-secondary-default text-foreground-icon-primary">
                  <Icon className="size-4" aria-hidden />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-body-medium text-text-primary truncate">{pillar.title}</span>
                    <Chip variant="caption" color={pillar.badgeColor}>
                      {pillar.badge}
                    </Chip>
                  </div>
                  <p className="m-0 mt-0.5 text-caption-1-regular text-text-tertiary">{pillar.detail}</p>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <section className="form-pane order-1 lg:order-2 flex items-center justify-center py-4 px-1 sm:p-6">
        <div className="auth-panel w-full max-w-[440px] rounded-3xl border border-border-table bg-background-primary-default p-6 sm:p-8 shadow-card">
          <div className="mb-5 flex flex-col gap-1.5">
            <div className="eyebrow text-caption-1-semibold uppercase tracking-wider text-accent-500">
              {eyebrow}
            </div>
            <h2 className="m-0 text-title-1-medium text-text-primary">{title}</h2>
            <p className="lede m-0 text-body-regular text-text-secondary">{lede}</p>
          </div>
          {children}
        </div>
      </section>
    </main>
  );
}

export function AuthLinks({ children }: { children: React.ReactNode }) {
  return <div className="links mt-5 flex flex-wrap items-center justify-between gap-3 text-body-medium">{children}</div>;
}

export { Link };
