import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { RiKey2Line } from "@remixicon/react";
import { AlertBanner, Button, PasswordField } from "@/design-system";
import { api } from "@/lib/api";
import { AuthShell } from "./AuthShell";

type Notice = { message: string; type: "success" | "error" };

export function ResetPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);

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
      window.setTimeout(() => navigate("/"), 900);
    } catch (error) {
      setNotice({ message: (error as Error).message, type: "error" });
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title="New Password"
      lede="Choose a strong password of at least 12 characters. Active sessions will be revoked."
      topAction={{ to: "/", label: "Sign In", kind: "signin" }}
      showcaseTitle={
        <>
          Secure
          <br />
          your access
        </>
      }
    >
      <form onSubmit={onSubmit} className="flex flex-col gap-4">
        {notice ? <AlertBanner tone={notice.type}>{notice.message}</AlertBanner> : null}

        <PasswordField
          id="password"
          name="password"
          label="New Password"
          required
          minLength={12}
          autoComplete="new-password"
          placeholder="Minimum 12 characters"
        />

        <Button
          type="submit"
          variant="primary"
          size="lg"
          loading={busy}
          leadingIcon={RiKey2Line}
          className="w-full"
        >
          {busy ? "Updating password…" : "Update Password"}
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
