import { useEffect, useId, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { RiArrowLeftLine, RiUserAddLine } from "@remixicon/react";
import authMockupDevice from "../assets/auth-mockup-device.jpg";
import authMockupConsole from "../assets/auth-mockup-console.jpg";
import authMockupPrism from "../assets/auth-mockup-prism.jpg";
import { ThemeToggle } from "./boardui/ThemeToggle";

export type AuthGateState = "idle" | "ready" | "busy" | "error" | "success";

type AuthShellProps = {
  title: string;
  lede: string;
  eyebrow?: string;
  showcaseTitle?: ReactNode;
  showcaseTopText?: string;
  topAction?: {
    to: string;
    label: string;
    kind?: "signup" | "signin";
  };
  gateState?: AuthGateState;
  gateLabel?: string;
  children: ReactNode;
};

type ShowcaseSlide = {
  id: string;
  tab: string;
  spec: string;
  src: string;
  variantClass: string;
  alt: string;
};

const SLIDES: ShowcaseSlide[] = [
  {
    id: "scan",
    tab: "01 Scan",
    spec: "Secrets · SCA · SAST · DAST",
    src: authMockupDevice,
    variantClass: "is-device",
    alt: "VERITAS repository verification mobile preview showing verified code branch and scan integrity",
  },
  {
    id: "matrix",
    tab: "02 Risk",
    spec: "5×5 Risk Matrix · KEV · EPSS",
    src: authMockupConsole,
    variantClass: "is-matrix",
    alt: "VERITAS 5x5 threat risk heatmap and pipeline telemetry slate preview",
  },
  {
    id: "gate",
    tab: "03 Gate",
    spec: "Argon2id · CycloneDX · Active IPS",
    src: authMockupPrism,
    variantClass: "is-prism",
    alt: "VERITAS cryptographic V-prism security gate hardware monolith",
  },
];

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
      {/* Left architectural arm */}
      <path
        d="M2.2 3.2H11.4C12.7 3.2 13.8 3.9 14.5 5.1L22.5 20.6L19.6 24.8H13.9C12.8 24.8 11.8 24.2 11.2 23.2L2.2 3.2Z"
        fill="currentColor"
      />
      {/* Right folded cobalt prism facet */}
      <path d="M23.7 23.2L34.2 3.2L23.9 9.8L19.9 16.5L23.7 23.2Z" fill={`url(#${gradId})`} />
      {/* Inner shadow bevel */}
      <path d="M19.9 16.5L23.9 9.8L27.1 13.6L23.7 23.2L19.9 16.5Z" fill="#0b1736" opacity="0.72" />
      {/* Top specular ridge */}
      <path d="M23.9 9.8L34.2 3.2L27.1 13.6L23.9 9.8Z" fill="#60a5fa" opacity="0.45" />
    </svg>
  );
}

export function AuthShell({
  title,
  lede,
  showcaseTitle,
  showcaseTopText = "Multi-engine vulnerability scanning — secrets, SCA, SAST & DAST.",
  topAction = { to: "/signup", label: "Sign Up", kind: "signup" },
  gateState = "idle",
  gateLabel = "VERITAS // GATE",
  children,
}: AuthShellProps) {
  const [slideIndex, setSlideIndex] = useState(0);
  const [autoCycle, setAutoCycle] = useState(true);

  useEffect(() => {
    if (!autoCycle || gateState === "busy") return;
    const mq = typeof window !== "undefined" ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
    if (mq?.matches) return;
    const timer = window.setInterval(() => {
      setSlideIndex((prev) => (prev + 1) % SLIDES.length);
    }, 6500);
    return () => window.clearInterval(timer);
  }, [autoCycle, gateState]);

  const activeSlide = SLIDES[slideIndex] ?? SLIDES[0];

  return (
    <main className="v-auth-stage">
      <div className="v-auth-card">
        {/* Left Dark Studio Showcase */}
        <section className="v-auth-showcase" data-state={gateState} aria-label="VERITAS platform highlights">
          <div className="v-auth-rings" aria-hidden="true">
            <div className="v-auth-ring v-auth-ring-1" />
            <div className="v-auth-ring v-auth-ring-2" />
            <div className="v-auth-ring v-auth-ring-3" />
          </div>

          <p className="v-auth-showcase-top m-0">{showcaseTopText}</p>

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
            <p className="v-auth-showcase-sub">{activeSlide.spec}</p>
          </div>

          <div className="v-auth-mockup-stage" aria-hidden="true">
            {SLIDES.map((slide, idx) => (
              <img
                key={slide.id}
                src={slide.src}
                alt={slide.alt}
                decoding="async"
                className={`v-auth-mockup-img ${slide.variantClass} ${idx === slideIndex ? "is-active" : ""}`}
              />
            ))}
          </div>

          <div className="v-auth-showcase-scrim" aria-hidden="true" />

          <div className="v-auth-showcase-footer">
            <div className="v-auth-slide-tabs" role="tablist" aria-label="Preview visuals">
              {SLIDES.map((slide, idx) => {
                const selected = idx === slideIndex;
                return (
                  <button
                    key={slide.id}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    className={`v-auth-slide-tab ${selected ? "is-active" : ""}`}
                    onClick={() => {
                      setAutoCycle(false);
                      setSlideIndex(idx);
                    }}
                  >
                    {slide.tab}
                  </button>
                );
              })}
            </div>

            <div className="v-auth-gate-badge" aria-live="polite">
              <span className="v-auth-gate-dot" aria-hidden="true" />
              <span>{gateLabel}</span>
            </div>
          </div>
        </section>

        {/* Right Crisp Auth Sheet */}
        <section className="v-auth-sheet">
          <header className="v-auth-sheet-head">
            <Link to="/" className="v-auth-brand" aria-label="VERITAS home">
              <VeritasPrismMark />
              <span className="v-auth-brand-wordmark">VERITAS</span>
            </Link>

            <div className="v-auth-head-actions">
              <ThemeToggle appearance="segmented" />
              {topAction ? (
                <Link to={topAction.to} className="v-auth-top-link">
                  {topAction.kind === "signin" ? (
                    <RiArrowLeftLine className="size-3.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <RiUserAddLine className="size-3.5 shrink-0" aria-hidden="true" />
                  )}
                  <span>{topAction.label}</span>
                </Link>
              ) : null}
            </div>
          </header>

          <div className="v-auth-sheet-body">
            <h2 className="v-auth-form-title">{title}</h2>
            {lede ? <p className="v-auth-form-lede">{lede}</p> : null}
            {children}
          </div>

          <footer className="v-auth-sheet-foot">
            <span>© {new Date().getFullYear()} VERITAS Security</span>
            <span className="v-auth-foot-meta">Argon2id · Audit Trail</span>
          </footer>
        </section>
      </div>
    </main>
  );
}

export function AuthLinks({ children }: { children: ReactNode }) {
  return <div className="v-auth-links-row">{children}</div>;
}

export { Link };
