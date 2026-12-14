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
import { AuthLinks, AuthShell, Link } from "../components/AuthShell";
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
        message: `Filled ${kind} credentials — click Sign in.`,
        type: "success",
      });
    },
    [busy],
  );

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

  return (
    <AuthShell title="Sign in" lede="Use your approved VERITAS account credentials.">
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
                Caps Lock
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

        <button type="submit" className="v-auth-submit" disabled={busy}>
          {busy ? (
            <>
              <RiLoader4Line className="size-4 v-auth-spinner" aria-hidden="true" />
              <span>Signing in…</span>
            </>
          ) : (
            <>
              <RiLoginBoxLine className="size-4" aria-hidden="true" />
              <span>Sign in</span>
            </>
          )}
        </button>

        <AuthLinks>
          <Link to="/signup" className="v-auth-link">
            Create account
          </Link>
          <Link to="/forgot" className="v-auth-link">
            Forgot password?
          </Link>
        </AuthLinks>

        <div className="v-auth-demo-wrap" aria-label="Quick fill demo accounts">
          <span className="v-auth-demo-label">Quick fill</span>
          <div className="v-auth-demo-grid">
            <button
              type="button"
              className={`v-auth-demo-btn ${activePreset === "user" ? "is-selected" : ""}`}
              onClick={() => fillDemo("user")}
              disabled={busy}
            >
              <span className="v-auth-demo-role">User</span>
              <span className="v-auth-demo-email">{DEMO.user.email}</span>
            </button>
            <button
              type="button"
              className={`v-auth-demo-btn ${activePreset === "admin" ? "is-selected" : ""}`}
              onClick={() => fillDemo("admin")}
              disabled={busy}
            >
              <span className="v-auth-demo-role">Admin</span>
              <span className="v-auth-demo-email">{DEMO.admin.email}</span>
            </button>
          </div>
        </div>
      </form>
    </AuthShell>
  );
}
