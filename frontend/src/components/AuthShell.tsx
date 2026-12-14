import { Link } from "react-router-dom";
import { RiCheckboxCircleLine } from "@remixicon/react";
import { BrandLockup } from "./BrandMark";
import { ThemeToggle } from "./boardui/ThemeToggle";

type AuthShellProps = {
  title: string;
  lede: string;
  eyebrow: string;
  children: React.ReactNode;
};

const HIGHLIGHTS = [
  "Multi-engine Secrets, SCA, SAST & DAST",
  "Approved identity & full audit trail",
  "EPSS, KEV, SBOM & SLA governance",
];

export function AuthShell({ title, lede, eyebrow, children }: AuthShellProps) {
  return (
    <main className="auth-shell min-h-screen w-full bg-background-canvas text-text-primary flex items-center justify-center p-4 sm:p-5">
      <div className="mx-auto grid w-full max-w-[820px] grid-cols-1 gap-4 lg:grid-cols-[340px_1fr] lg:items-center">
        <section className="brand-pane order-2 lg:order-1 flex flex-col justify-start gap-5 rounded-2xl border border-border-table bg-background-secondary-default p-5 shadow-card">
          <div className="flex items-center justify-between gap-2.5">
            <div className="inline-flex items-center rounded-lg bg-white px-2 py-1 shadow-xs border border-neutral-200/80">
              <BrandLockup className="!w-[100px] !h-auto block shrink-0" />
            </div>
            <ThemeToggle appearance="segmented" />
          </div>

          <div className="flex flex-col gap-1">
            <h1 className="m-0 text-title-2-semibold tracking-tight text-text-primary">
              Verified workspace access
            </h1>
            <p className="m-0 text-body-2-regular text-text-secondary">
              Code intelligence and vulnerability governance for security teams.
            </p>
          </div>

          <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
            {HIGHLIGHTS.map((item) => (
              <li
                key={item}
                className="flex items-center gap-2 rounded-lg bg-background-inner-default px-2.5 py-1.5 text-caption-1-medium text-text-primary shadow-card"
              >
                <RiCheckboxCircleLine className="size-3.5 shrink-0 text-accent-500" aria-hidden />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="form-pane order-1 lg:order-2 flex items-center justify-center">
          <div className="auth-panel w-full max-w-[420px] rounded-2xl border border-border-table bg-background-primary-default p-5 sm:p-6 shadow-card">
            <div className="mb-4 flex flex-col gap-1">
              <div className="text-caption-1-semibold uppercase tracking-wider text-accent-500">
                {eyebrow}
              </div>
              <h2 className="m-0 text-title-2-semibold text-text-primary">{title}</h2>
              {lede && <p className="lede !mb-0 text-body-2-regular text-text-secondary">{lede}</p>}
            </div>
            {children}
          </div>
        </section>
      </div>
    </main>
  );
}

export function AuthLinks({ children }: { children: React.ReactNode }) {
  return <div className="links mt-5 flex flex-wrap items-center justify-between gap-3 text-body-medium">{children}</div>;
}

export { Link };
