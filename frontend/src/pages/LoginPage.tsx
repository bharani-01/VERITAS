import { useCallback, useEffect, useState, type FormEvent, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";
import {
  RiCheckboxCircleLine,
  RiErrorWarningLine,
  RiEyeLine,
  RiEyeOffLine,
  RiInformationLine,
  RiLoader4Line,
  RiLoginBoxLine,
} from "@remixicon/react";
import { AuthShell, Link, type AuthGateState } from "../components/AuthShell";
import { api } from "../lib/api";
import type { User } from "../lib/api";

/** Local demo fills — college/dev convenience only. */
const DEMO = {
  user: {
    email: "bharani.cyber@gmail.com",
    password: "<Bharani@321>",
  },
  admin: {
    email: "admin@bharani-01.xyz",
    password: "VeritasDemo!2026",
  },
} as const;

type Notice = { message: string; type: "info" | "success" | "error" };

export function LoginPage() {
  const navigate = useNavigate();
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLock, setCapsLock] = useState(false);

  useEffect(() => {
    let active = true;
    api<{ user: User }>("/auth/me")
      .then(({ user: current }) => {
        if (!active) return;
        if (current?.status === "active") {
          navigate(current.role === "admin" ? "/admin/" : "/user/", { replace: true });
        }
      })
      .catch(() => {
        /* Not logged in, stay on LoginPage */
      });
    return () => {
      active = false;
    };
  }, [navigate]);

  const fillDemo = useCallback(
    (kind: keyof typeof DEMO) => {
      if (busy) return;
      const next = DEMO[kind];
      setEmail(next.email);
      setPassword(next.password);
      setNotice({
        message: `Loaded ${kind} demo credentials — click Sign In to continue.`,
        type: "info",
      });
    },
    [busy],
  );

  useEffect(() => {
    function onWindowKey(e: globalThis.KeyboardEvent) {
      if (!e.altKey || e.ctrlKey || e.metaKey) return;
      if (e.key === "1") {
        e.preventDefault();
        fillDemo("user");
      } else if (e.key === "2") {
        e.preventDefault();
        fillDemo("admin");
      }
    }
    window.addEventListener("keydown", onWindowKey);
    return () => window.removeEventListener("keydown", onWindowKey);
  }, [fillDemo]);

  function syncCapsLock(event: KeyboardEvent<HTMLInputElement>) {
    setCapsLock(event.getModifierState("CapsLock"));
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const data = await api<{ user: User }>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      navigate(data.user.role === "admin" ? "/admin/" : "/user/");
    } catch (error) {
      setNotice({ message: (error as Error).message, type: "error" });
      setBusy(false);
    }
  }

  const activePreset =
    email === DEMO.user.email && password === DEMO.user.password
      ? "user"
      : email === DEMO.admin.email && password === DEMO.admin.password
        ? "admin"
        : null;

  const gateState: AuthGateState = busy
    ? "busy"
    : notice?.type === "error"
      ? "error"
      : activePreset || (email.trim() && password)
        ? "ready"
        : "idle";

  const gateLabel = busy
    ? "VERIFYING // ARGON2"
    : notice?.type === "error"
      ? "GATE // DENIED"
      : activePreset === "admin"
        ? "PRESET // ADMIN"
        : activePreset === "user"
          ? "PRESET // USER"
          : "VERITAS // GATE";

  return (
    <AuthShell
      title="Sign In"
      lede="Access your verified repository workspace."
      topAction={{ to: "/signup", label: "Sign Up", kind: "signup" }}
      gateState={gateState}
      gateLabel={gateLabel}
    >
      <form onSubmit={onSubmit}>
        <div
          className={`v-auth-notice ${notice ? `is-visible is-${notice.type}` : ""}`}
          role="status"
          aria-live="polite"
        >
          {notice?.type === "error" ? (
            <RiErrorWarningLine className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
          ) : notice?.type === "success" ? (
            <RiCheckboxCircleLine className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
          ) : notice ? (
            <RiInformationLine className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
          ) : null}
          <span>{notice?.message || ""}</span>
        </div>

        <div className="v-auth-field">
          <div className="v-auth-label-row">
            <label htmlFor="email" className="v-auth-label">
              Email
            </label>
          </div>
          <div className="v-auth-input-wrap">
            <input
              id="email"
              name="email"
              type="email"
              required
              autoComplete="email"
              placeholder="name@organization.com"
              className="v-auth-input"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
        </div>

        <div className="v-auth-field">
          <div className="v-auth-label-row">
            <label htmlFor="password" className="v-auth-label">
              Password
            </label>
            {capsLock ? (
              <span className="v-auth-capslock" role="status">
                CAPS LOCK
              </span>
            ) : null}
          </div>
          <div className="v-auth-input-wrap">
            <input
              id="password"
              name="password"
              type={showPassword ? "text" : "password"}
              required
              autoComplete="current-password"
              placeholder="Enter your password"
              className="v-auth-input has-trailing"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={syncCapsLock}
              onKeyUp={syncCapsLock}
              onBlur={() => setCapsLock(false)}
            />
            <button
              type="button"
              className="v-auth-eye-btn"
              aria-label={showPassword ? "Hide password" : "Show password"}
              aria-pressed={showPassword}
              onClick={() => setShowPassword((prev) => !prev)}
            >
              {showPassword ? (
                <RiEyeLine className="size-4" aria-hidden="true" />
              ) : (
                <RiEyeOffLine className="size-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        <div className="v-auth-forgot-row">
          <Link to="/forgot" className="v-auth-inline-link">
            Forgot password?
          </Link>
        </div>

        <button type="submit" className="v-auth-submit" disabled={busy}>
          {busy ? (
            <>
              <RiLoader4Line className="size-4 v-auth-spinner" aria-hidden="true" />
              <span>Signing in…</span>
            </>
          ) : (
            <>
              <RiLoginBoxLine className="size-4" aria-hidden="true" />
              <span>Sign In</span>
            </>
          )}
        </button>

        <div className="v-auth-demo-wrap" aria-label="Quick fill demo accounts">
          <div className="v-auth-demo-head">
            <span className="v-auth-demo-label">Demo quick-fill</span>
            <span className="v-auth-demo-keys" aria-hidden="true">
              Alt+1 · Alt+2
            </span>
          </div>
          <div className="v-auth-demo-grid">
            <button
              type="button"
              className={`v-auth-demo-pill ${activePreset === "user" ? "is-selected" : ""}`}
              onClick={() => fillDemo("user")}
              disabled={busy}
            >
              <span className="v-auth-demo-pill-top">
                <span className="v-auth-demo-role">User</span>
                <span className="v-auth-demo-tag">{activePreset === "user" ? "Loaded" : "Alt+1"}</span>
              </span>
              <span className="v-auth-demo-email">{DEMO.user.email}</span>
            </button>
            <button
              type="button"
              className={`v-auth-demo-pill ${activePreset === "admin" ? "is-selected" : ""}`}
              onClick={() => fillDemo("admin")}
              disabled={busy}
            >
              <span className="v-auth-demo-pill-top">
                <span className="v-auth-demo-role">Admin</span>
                <span className="v-auth-demo-tag">{activePreset === "admin" ? "Loaded" : "Alt+2"}</span>
              </span>
              <span className="v-auth-demo-email">{DEMO.admin.email}</span>
            </button>
          </div>
        </div>
      </form>
    </AuthShell>
  );
}
