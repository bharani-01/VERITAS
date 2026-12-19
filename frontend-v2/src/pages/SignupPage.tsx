import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { RiUserAddLine } from "@remixicon/react";
import { AlertBanner, Button, PasswordField, TextField } from "@/design-system";
import { api } from "@/lib/api";
import { AuthShell } from "./AuthShell";

type Notice = { message: string; type: "info" | "success" | "error" };

export function SignupPage() {
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);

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
      title="Create Account"
      lede="Email verification and administrator approval are required before accessing repositories."
      topAction={{ to: "/", label: "Sign In", kind: "signin" }}
      showcaseTitle={
        <>
          Create
          <br />
          your account
        </>
      }
    >
      <form onSubmit={onSubmit} className="flex flex-col gap-4">
        {notice ? (
          <AlertBanner tone={notice.type === "error" ? "error" : "success"}>{notice.message}</AlertBanner>
        ) : null}

        <TextField
          id="display_name"
          name="display_name"
          label="Display Name"
          required
          maxLength={120}
          autoComplete="name"
          placeholder="Your full name"
          className="h-10"
        />

        <TextField
          id="email"
          name="email"
          type="email"
          label="Email Address"
          required
          autoComplete="email"
          placeholder="you@domain.com"
          className="h-10"
        />

        <PasswordField
          id="password"
          name="password"
          label="Password"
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
          leadingIcon={RiUserAddLine}
          className="mt-1 w-full"
        >
          {busy ? "Creating account…" : "Create Account"}
        </Button>

        <div className="pt-1 text-center text-[13px] text-[var(--text-muted)]">
          Already registered?{" "}
          <Link to="/" className="font-semibold text-[var(--text-accent)] no-underline hover:underline">
            Sign in instead
          </Link>
        </div>
      </form>
    </AuthShell>
  );
}
