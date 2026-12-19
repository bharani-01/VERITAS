import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { RiLoginBoxLine, RiUserAddLine } from "@remixicon/react";
import authMockupDevice from "@/assets/auth-mockup-device.png";
import { BrandLockup, ButtonLink, ThemeToggle } from "@/design-system";

type AuthShellProps = {
  title: string;
  lede?: string;
  showcaseTitle?: ReactNode;
  topAction?: {
    to: string;
    label: string;
    kind: "signup" | "signin";
  };
  children: ReactNode;
};

export function AuthShell({ title, lede, showcaseTitle, topAction, children }: AuthShellProps) {
  return (
    <main className="grid min-h-dvh w-full grid-cols-1 bg-[#000000] text-[var(--text-primary)] lg:grid-cols-[minmax(420px,46%)_minmax(0,54%)]">
      {/* Left Pitch-Black Observatory Showcase */}
      <section
        aria-label="VERITAS Security Observatory"
        className="relative order-2 flex min-h-[420px] flex-col justify-between overflow-hidden bg-[#000000] pt-12 text-[#f4f7fb] lg:order-1 lg:min-h-dvh lg:pt-20"
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 overflow-hidden"
        >
          <div className="absolute top-[28%] left-1/2 size-[240px] -translate-x-1/2 -translate-y-1/2 rounded-full border border-[#60a5fa]/25" />
          <div className="absolute top-[28%] left-1/2 size-[420px] -translate-x-1/2 -translate-y-1/2 rounded-full border border-white/10" />
          <div className="absolute top-[28%] left-1/2 size-[600px] -translate-x-1/2 -translate-y-1/2 rounded-full border border-white/5" />
        </div>

        <div className="relative z-10 mx-auto max-w-md px-8 text-center">
          <div className="mb-4 inline-flex items-center gap-2 rounded-[4px] border border-[#222c3c] bg-[#080b10] px-2.5 py-1 font-mono text-[11px] font-semibold tracking-[0.08em] text-[#93c5fd] uppercase">
            <span>VERITAS v2 · SAST · SCA · DAST · KEV</span>
          </div>
          <h1 className="m-0 text-[clamp(2rem,3.5vw,3rem)] leading-[1.08] font-bold tracking-[-0.03em] text-white">
            {showcaseTitle ?? (
              <>
                Verify
                <br />
                every commit
              </>
            )}
          </h1>
        </div>

        <div className="pointer-events-none relative z-10 flex flex-1 items-end justify-start pt-8">
          <img
            src={authMockupDevice}
            alt="VERITAS security scan preview"
            decoding="async"
            className="block max-h-[62dvh] w-[94%] max-w-[560px] object-contain object-left-bottom drop-shadow-[0_24px_48px_rgba(0,0,0,0.85)] select-none"
          />
        </div>
      </section>

      {/* Right Pure Light / Deep Black Auth Surface */}
      <section className="order-1 flex min-h-0 flex-col justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-5 py-6 sm:px-10 lg:order-2 lg:min-h-dvh lg:border-b-0 lg:border-l lg:px-14 lg:py-8">
        <header className="flex flex-wrap items-center justify-between gap-4">
          <Link to="/" aria-label="VERITAS home" className="no-underline">
            <BrandLockup />
          </Link>

          <div className="flex items-center gap-2.5">
            <ThemeToggle appearance="segmented" />
            {topAction ? (
              <ButtonLink
                to={topAction.to}
                variant="secondary"
                size="sm"
                leadingIcon={topAction.kind === "signup" ? RiUserAddLine : RiLoginBoxLine}
              >
                {topAction.label}
              </ButtonLink>
            ) : null}
          </div>
        </header>

        <div className="mx-auto my-10 w-full max-w-[400px] lg:my-auto lg:py-6">
          <div className="mb-6">
            <h2 className="m-0 text-[28px] leading-[1.18] font-bold tracking-[-0.025em] text-[var(--text-primary)]">
              {title}
            </h2>
            {lede ? (
              <p className="m-0 mt-2 text-[14px] leading-relaxed text-[var(--text-muted)]">{lede}</p>
            ) : null}
          </div>
          {children}
        </div>

        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-4 text-[12px] text-[var(--text-muted)]">
          <span>© {new Date().getFullYear()} VERITAS Security Platform</span>
          <Link
            to="/ui-kit"
            className="font-mono text-[11.5px] font-semibold text-[var(--text-accent)] no-underline hover:underline"
          >
            UI Kit &amp; Contrast Matrix →
          </Link>
        </footer>
      </section>
    </main>
  );
}
