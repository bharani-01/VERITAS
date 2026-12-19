import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { RiMailSendLine } from "@remixicon/react";
import { AlertBanner, Button, TextField } from "@/design-system";
import { api } from "@/lib/api";
import { AuthShell } from "./AuthShell";

type Notice = { message: string; type: "success" | "error" };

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
      lede="We will email a single-use reset link if an active account uses this address."
      topAction={{ to: "/", label: "Sign In", kind: "signin" }}
      showcaseTitle={
        <>
          Reset
          <br />
          your password
        </>
      }
    >
      <form onSubmit={onSubmit} className="flex flex-col gap-4">
        {notice ? <AlertBanner tone={notice.type}>{notice.message}</AlertBanner> : null}

        <TextField
          id="email"
          name="email"
          type="email"
          label="Account Email"
          required
          autoComplete="email"
          placeholder="you@domain.com"
          className="h-10"
        />

        <Button
          type="submit"
          variant="primary"
          size="lg"
          loading={busy}
          leadingIcon={RiMailSendLine}
          className="w-full"
        >
          {busy ? "Sending link…" : "Send Reset Link"}
        </Button>

        <div className="pt-1 text-center text-[13px]">
          <Link to="/" className="font-semibold text-[var(--text-accent)] no-underline hover:underline">
            Return to sign in
          </Link>
        </div>
      </form>
    </AuthShell>
  );
}
