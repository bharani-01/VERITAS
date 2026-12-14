import { useState, type FormEvent } from "react";
import {
  RiCheckboxCircleLine,
  RiErrorWarningLine,
  RiInformationLine,
  RiLoader4Line,
  RiMailSendLine,
} from "@remixicon/react";
import { AuthLinks, AuthShell, Link } from "../components/AuthShell";
import { api } from "../lib/api";

type Notice = { message: string; type: "info" | "success" | "error" };

export function ForgotPage() {
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    const form = new FormData(event.currentTarget);
    try {
      const result = await api<{ message: string }>("/auth/password-reset/request", {
        method: "POST",
        body: JSON.stringify({ email: form.get("email") }),
      });
      setNotice({ message: result.message, type: "success" });
    } catch (error) {
      setNotice({ message: (error as Error).message, type: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title="Reset Password"
      lede="We will send a single-use recovery link if an active account uses this email."
      showcaseTitle={
        <>
          Zero-trust
          <br />
          key recovery
        </>
      }
      topAction={{ to: "/", label: "Sign In", kind: "signin" }}
      gateState={busy ? "busy" : notice?.type === "error" ? "error" : notice?.type === "success" ? "success" : "idle"}
      gateLabel={busy ? "DISPATCHING…" : notice?.type === "success" ? "LINK SENT" : "RECOVERY // GATE"}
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
            />
          </div>
        </div>

        <button type="submit" className="v-auth-submit" disabled={busy}>
          {busy ? (
            <>
              <RiLoader4Line className="size-4 v-auth-spinner" aria-hidden="true" />
              <span>Sending link…</span>
            </>
          ) : (
            <>
              <RiMailSendLine className="size-4" aria-hidden="true" />
              <span>Send Reset Link</span>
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
