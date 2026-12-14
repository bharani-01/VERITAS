import { useEffect, useId, type ReactNode } from "react";
import { Link } from "react-router-dom";
import authMockupDevice from "../assets/auth-mockup-device.jpg";
import { applyTheme, readTheme } from "../lib/theme";

type AuthShellProps = {
  title: string;
  lede: string;
  showcaseTitle?: ReactNode;
  showcaseSubtitle?: string;
  children: ReactNode;
};

function VeritasPrismMark() {
  const gradId = `veritas-prism-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  return (
    <svg
      width="28"
      height="22"
      viewBox="0 0 36 28"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <defs>
        <linearGradient id={gradId} x1="19" y1="22" x2="34" y2="3" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0f2557" />
          <stop offset="48%" stopColor="#1d4ed8" />
          <stop offset="100%" stopColor="#60a5fa" />
        </linearGradient>
      </defs>
      <path
        d="M2.2 3.2H11.4C12.7 3.2 13.8 3.9 14.5 5.1L22.5 20.6L19.6 24.8H13.9C12.8 24.8 11.8 24.2 11.2 23.2L2.2 3.2Z"
        fill="currentColor"
      />
      <path d="M23.7 23.2L34.2 3.2L23.9 9.8L19.9 16.5L23.7 23.2Z" fill={`url(#${gradId})`} />
      <path d="M19.9 16.5L23.9 9.8L27.1 13.6L23.7 23.2L19.9 16.5Z" fill="#0b1736" opacity="0.72" />
      <path d="M23.9 9.8L34.2 3.2L27.1 13.6L23.9 9.8Z" fill="#60a5fa" opacity="0.45" />
    </svg>
  );
}

export function AuthShell({
  title,
  lede,
  showcaseTitle,
  showcaseSubtitle = "Code intelligence and vulnerability governance for security teams.",
  children,
}: AuthShellProps) {
  useEffect(() => {
    applyTheme("system", { persist: false });
    const mq = typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    const onSystemChange = () => applyTheme("system", { persist: false });
    mq?.addEventListener("change", onSystemChange);
    return () => {
      mq?.removeEventListener("change", onSystemChange);
      applyTheme(readTheme(), { persist: false });
    };
  }, []);

  return (
    <main className="v-auth-page">
      <section className="v-auth-showcase" aria-label="VERITAS overview">
        <div className="v-auth-rings" aria-hidden="true">
          <div className="v-auth-ring v-auth-ring-1" />
          <div className="v-auth-ring v-auth-ring-2" />
          <div className="v-auth-ring v-auth-ring-3" />
        </div>

        <p className="v-auth-showcase-top">{showcaseSubtitle}</p>

        <div className="v-auth-showcase-hero">
          <h1 className="v-auth-showcase-title">
            {showcaseTitle ?? (
              <>
                Verify
                <br />
                every commit
              </>
            )}
          </h1>
        </div>

        <div className="v-auth-mockup-stage" aria-hidden="true">
          <img
            src={authMockupDevice}
            alt="VERITAS security scan verification preview"
            decoding="async"
            className="v-auth-mockup-img"
          />
        </div>
      </section>

      <section className="v-auth-main">
        <header className="v-auth-header">
          <Link to="/" className="v-auth-brand" aria-label="VERITAS home">
            <VeritasPrismMark />
            <span className="v-auth-brand-wordmark">VERITAS</span>
          </Link>
        </header>

        <div className="v-auth-body">
          <h2 className="v-auth-title">{title}</h2>
          {lede ? <p className="v-auth-lede">{lede}</p> : null}
          {children}
        </div>

        <footer className="v-auth-footer">
          <span>© {new Date().getFullYear()} VERITAS</span>
        </footer>
      </section>
    </main>
  );
}

export function AuthLinks({ children }: { children: ReactNode }) {
  return <div className="v-auth-links-row">{children}</div>;
}

export { Link };
