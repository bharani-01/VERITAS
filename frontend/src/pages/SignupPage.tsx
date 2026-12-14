import { useState, type FormEvent, type KeyboardEvent } from "react";
import {
  RiCheckboxCircleLine,
  RiErrorWarningLine,
  RiEyeLine,
  RiEyeOffLine,
  RiInformationLine,
  RiLoader4Line,
  RiUserAddLine,
} from "@remixicon/react";
import { AuthLinks, AuthShell, Link } from "../components/AuthShell";
import { api } from "../lib/api";

type Notice = { message: string; type: "info" | "success" | "error" };

export function SignupPage() {
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [capsLock, setCapsLock] = useState(false);

  function syncCapsLock(event: KeyboardEvent<HTMLInputElement>) {
    setCapsLock(event.getModifierState("CapsLock"));
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    const form = event.currentTarget;
    const data = new FormData(form);
    try {
      const result = await api<{ message: string }>("/auth/signup", {
        method: "POST",
        body: JSON.stringify({
          display_name: data.get("display_name"),
          email: data.get("email"),
          password: data.get("password"),
        }),
      });
      setNotice({ message: result.message, type: "success" });
      form.reset();
    } catch (error) {
      setNotice({ message: (error as Error).message, type: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title="Create account"
      lede="Register with a strong password. Email verification is required."
      showcaseTitle={
        <>
          Governed
          <br />
          repo access
        </>
      }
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
            <label htmlFor="display_name" className="v-auth-label">
              Display name
            </label>
          </div>
          <div className="v-auth-input-wrap">
            <input
              id="display_name"
              name="display_name"
              required
              maxLength={120}
              autoComplete="name"
              placeholder="Your name"
              className="v-auth-input"
            />
          </div>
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
              minLength={12}
              autoComplete="new-password"
              placeholder="At least 12 characters"
              aria-describedby="password-hint"
              className="v-auth-input has-trailing"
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
          <p id="password-hint" className="v-auth-hint">
            At least 12 characters.
          </p>
        </div>

        <button type="submit" className="v-auth-submit" disabled={busy}>
          {busy ? (
            <>
              <RiLoader4Line className="size-4 v-auth-spinner" aria-hidden="true" />
              <span>Creating account…</span>
            </>
          ) : (
            <>
              <RiUserAddLine className="size-4" aria-hidden="true" />
              <span>Create account</span>
            </>
          )}
        </button>

        <AuthLinks>
          <Link to="/" className="v-auth-link">
            Already have an account?
          </Link>
        </AuthLinks>
      </form>
    </AuthShell>
  );
}
