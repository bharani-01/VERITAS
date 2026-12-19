import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AlertBanner } from "@/design-system";
import { api } from "@/lib/api";
import { AuthShell } from "./AuthShell";

type Notice = { message: string; type: "info" | "success" | "error" };

export function VerifyPage() {
  const [params] = useSearchParams();
  const token = params.get("token");
  const [result, setResult] = useState<{ token: string; notice: Notice } | null>(null);

  useEffect(() => {
    if (!token) return;
    let active = true;
    api<{ message: string }>("/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ token }),
    })
      .then((data) => {
        if (active) setResult({ token, notice: { message: data.message, type: "success" } });
      })
      .catch((error: Error) => {
        if (active) setResult({ token, notice: { message: error.message, type: "error" } });
      });
    return () => {
      active = false;
    };
  }, [token]);

  const notice: Notice = !token
    ? { message: "This verification link is invalid or expired.", type: "error" }
    : result && result.token === token
      ? result.notice
      : { message: "Verifying your email address…", type: "info" };

  return (
    <AuthShell
      title="Confirm Email"
      topAction={{ to: "/", label: "Sign In", kind: "signin" }}
      showcaseTitle={
        <>
          Verify
          <br />
          your email
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <AlertBanner tone={notice.type}>{notice.message}</AlertBanner>
        <div className="text-[13px]">
          <Link to="/" className="font-semibold text-[var(--text-accent)] no-underline hover:underline">
            Return to sign in →
          </Link>
        </div>
      </div>
    </AuthShell>
  );
}
