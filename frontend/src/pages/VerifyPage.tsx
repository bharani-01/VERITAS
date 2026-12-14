import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { RiCheckboxCircleLine, RiErrorWarningLine, RiInformationLine } from "@remixicon/react";
import { AuthLinks, AuthShell, Link } from "../components/AuthShell";
import { api } from "../lib/api";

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
      : { message: "Verifying…", type: "info" };

  return (
    <AuthShell
      title="Confirm Email"
      lede="Validating your one-time email verification token."
      showcaseTitle={
        <>
          Confirm
          <br />
          your identity
        </>
      }
      topAction={{ to: "/", label: "Sign In", kind: "signin" }}
      gateState={notice.type === "info" ? "busy" : notice.type}
      gateLabel={notice.type === "info" ? "VALIDATING…" : notice.type === "success" ? "VERIFIED" : "TOKEN INVALID"}
    >
      <div className={`v-auth-notice is-visible is-${notice.type}`} role="status" aria-live="polite">
        {notice.type === "error" ? (
          <RiErrorWarningLine className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
        ) : notice.type === "success" ? (
          <RiCheckboxCircleLine className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
        ) : (
          <RiInformationLine className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
        )}
        <span>{notice.message}</span>
      </div>
      <AuthLinks>
        <Link to="/" className="v-auth-inline-link">
          Return to sign in
        </Link>
      </AuthLinks>
    </AuthShell>
  );
}
