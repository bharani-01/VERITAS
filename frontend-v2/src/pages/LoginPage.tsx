import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { RiLoginBoxLine } from "@remixicon/react";
import { AlertBanner, Button, PasswordField, TextField } from "@/design-system";
import { api, type User } from "@/lib/api";
import { cx } from "@/utils/cx";
import { AuthShell } from "./AuthShell";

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
        /* Not authenticated */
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
        message: `Filled ${kind} credentials — click Sign In.`,
        type: "success",
      });
    },
    [busy],
  );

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
    <AuthShell title="Sign In" topAction={{ to: "/signup", label: "Sign Up", kind: "signup" }}>
      <form onSubmit={onSubmit} className="flex flex-col gap-4">
        {notice ? (
          <AlertBanner tone={notice.type === "error" ? "error" : notice.type === "success" ? "success" : "info"}>
            {notice.message}
          </AlertBanner>
        ) : null}

        <TextField
          id="email"
          name="email"
          type="email"
          label="Email Address"
          required
          autoComplete="email"
          placeholder="you@domain.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className="h-10"
        />

        <PasswordField
          id="password"
          name="password"
          label="Password"
          required
          autoComplete="current-password"
          placeholder="Enter your password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />

        <div className="flex items-center justify-between">
          <Link
            to="/forgot"
            className="text-[13px] font-semibold text-[var(--text-accent)] no-underline hover:underline"
          >
            Forgot password?
          </Link>
        </div>

        <Button
          type="submit"
          variant="primary"
          size="lg"
          loading={busy}
          leadingIcon={RiLoginBoxLine}
          className="w-full"
        >
          {busy ? "Signing in…" : "Sign In"}
        </Button>

        <div className="mt-2 border-t border-[var(--border-subtle)] pt-4" aria-label="Demo quick fills">
          <p className="m-0 mb-2.5 font-mono text-[11px] font-semibold tracking-[0.06em] text-[var(--text-muted)] uppercase">
            Demo Credentials
          </p>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => fillDemo("user")}
              className={cx(
                "flex cursor-pointer flex-col items-start gap-0.5 rounded-[6px] border px-3 py-2 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)] disabled:opacity-50",
                activePreset === "user"
                  ? "border-[var(--btn-primary-bg)] bg-[var(--bg-active-row)]"
                  : "border-[var(--border-control)] bg-[var(--bg-subtle)] hover:border-[var(--text-primary)]",
              )}
            >
              <span className="text-[12.5px] font-bold text-[var(--text-primary)]">User Workspace</span>
              <span className="max-w-full truncate font-mono text-[11px] text-[var(--text-muted)]">
                {DEMO.user.email}
              </span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => fillDemo("admin")}
              className={cx(
                "flex cursor-pointer flex-col items-start gap-0.5 rounded-[6px] border px-3 py-2 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)] disabled:opacity-50",
                activePreset === "admin"
                  ? "border-[var(--btn-primary-bg)] bg-[var(--bg-active-row)]"
                  : "border-[var(--border-control)] bg-[var(--bg-subtle)] hover:border-[var(--text-primary)]",
              )}
            >
              <span className="text-[12.5px] font-bold text-[var(--text-primary)]">Admin Console</span>
              <span className="max-w-full truncate font-mono text-[11px] text-[var(--text-muted)]">
                {DEMO.admin.email}
              </span>
            </button>
          </div>
        </div>
      </form>
    </AuthShell>
  );
}
