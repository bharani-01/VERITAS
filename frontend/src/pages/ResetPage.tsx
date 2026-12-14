import { useState, type FormEvent, type KeyboardEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  RiCheckboxCircleLine,
  RiErrorWarningLine,
  RiEyeLine,
  RiEyeOffLine,
  RiInformationLine,
  RiKey2Line,
  RiLoader4Line,
} from "@remixicon/react";
import { AuthLinks, AuthShell, Link } from "../components/AuthShell";
import { api } from "../lib/api";

type Notice = { message: string; type: "info" | "success" | "error" };

export function ResetPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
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
    const form = new FormData(event.currentTarget);
    try {
      const result = await api<{ message: string }>("/auth/password-reset/confirm", {
        method: "POST",
        body: JSON.stringify({
          token: params.get("token"),
          password: form.get("password"),
        }),
      });
      setNotice({ message: result.message, type: "success" });
      setTimeout(() => navigate("/"), 900);
    } catch (error) {
      setNotice({ message: (error as Error).message, type: "error" });
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title="New Password"
      lede="Choose a replacement password. All active sessions will be revoked."
      showcaseTitle={
        <>
          Rotate
          <br />
          credentials
        </>
      }
      topAction={{ to: "/", label: "Sign In", kind: "signin" }}
      gateState={busy ? "busy" : notice?.type === "error" ? "error" : notice?.type === "success" ? "success" : "idle"}
      gateLabel={busy ? "ROTATING…" : notice?.type === "success" ? "ROTATED" : "RECOVERY // GATE"}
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
            <label htmlFor="password" className="v-auth-label">
              New password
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
              minLength={12}
              autoComplete="new-password"
              placeholder="Minimum 12 characters"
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
        </div>

        <button type="submit" className="v-auth-submit" disabled={busy}>
          {busy ? (
            <>
              <RiLoader4Line className="size-4 v-auth-spinner" aria-hidden="true" />
              <span>Updating password…</span>
            </>
          ) : (
            <>
              <RiKey2Line className="size-4" aria-hidden="true" />
              <span>Update Password</span>
            </>
          )}
        </button>

        <AuthLinks>
          <Link to="/" className="v-auth-inline-link">
            Return to sign in
          </Link>
        </AuthLinks>
      </form>
    </AuthShell>
  );
}
