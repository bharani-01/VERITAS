import { useState, type FormEvent } from "react";
import { useOutletContext } from "react-router-dom";
import { RiCheckLine, RiKeyLine, RiSaveLine, RiUser3Line } from "@remixicon/react";
import {
  AlertBanner,
  Badge,
  Button,
  ButtonLink,
  PageHeader,
  Panel,
  TextField,
  useToast,
} from "@/design-system";
import { api, type User } from "@/lib/api";
import { avatarUrl } from "@/lib/avatars";
import { useDocumentTitle } from "@/lib/documentTitle";
import { cx } from "@/utils/cx";

const AVATAR_KEYS = [
  "slate",
  "forest",
  "ocean",
  "amber",
  "rose",
  "violet",
  "graphite",
  "mint",
] as const;

type OutletCtx = {
  user: User;
  setUser?: (u: User) => void;
};

/** Administrator identity editor. Strictly isolated from user/*. */
export function AdminProfilePage() {
  useDocumentTitle("Admin Profile · VERITAS");
  const { user, setUser } = useOutletContext<OutletCtx>();
  const { push } = useToast();

  const [displayName, setDisplayName] = useState(user.display_name || "");
  const [username, setUsername] = useState(user.username || "");
  const [avatar, setAvatar] = useState(user.avatar || "slate");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setSaved(false);
    setError(null);
    try {
      const res = await api<{ user: User; message: string }>("/auth/me", {
        method: "POST",
        body: JSON.stringify({
          display_name: displayName.trim(),
          username: username.trim().toLowerCase(),
          avatar,
        }),
      });
      setUser?.(res.user);
      setSaved(true);
      push("Administrator profile updated", "success");
      window.setTimeout(() => setSaved(false), 2400);
    } catch (err) {
      setError((err as Error).message || "Could not update profile.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto flex w-full max-w-[920px] flex-1 flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
      <PageHeader
        title="Administrator Profile"
        subtitle="Update your administrator handle, avatar, and email-verified identity metadata."
        actions={
          <ButtonLink to="/forgot" variant="secondary" leadingIcon={RiKeyLine}>
            Change password
          </ButtonLink>
        }
      />

      {error ? <AlertBanner tone="error">{error}</AlertBanner> : null}

      <Panel calibrated>
        <div className="mb-5 flex flex-wrap items-center gap-4 border-b border-[var(--border-subtle)] pb-5">
          <img
            src={avatarUrl(avatar)}
            alt={displayName || user.email}
            className="size-16 rounded-[10px] border border-[var(--border-control)] bg-[var(--bg-subtle)] object-cover"
          />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="m-0 text-[17px] font-bold text-[var(--text-primary)]">
                {displayName || user.display_name}
              </h2>
              <Badge tone="critical" className="uppercase">
                {user.role}
              </Badge>
              <Badge tone="success">{user.status}</Badge>
            </div>
            <p className="m-0 mt-1 font-mono text-[12.5px] text-[var(--text-muted)]">
              @{username || user.username} · {user.email}
            </p>
          </div>
        </div>

        <form onSubmit={onSubmit} className="flex flex-col gap-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <TextField
              label="Display name"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              required
              maxLength={120}
            />
            <TextField
              label="Username"
              mono
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              minLength={3}
              maxLength={32}
            />
          </div>

          <div className="flex flex-col gap-2">
            <span className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
              <RiUser3Line className="size-3.5 text-[var(--text-muted)]" aria-hidden="true" />
              Avatar preset
            </span>
            <div className="grid grid-cols-4 gap-2.5 sm:grid-cols-8">
              {AVATAR_KEYS.map((key) => {
                const selected = avatar === key;
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setAvatar(key)}
                    aria-label={`Select ${key} avatar`}
                    aria-pressed={selected}
                    className={cx(
                      "group relative flex cursor-pointer flex-col items-center gap-1.5 rounded-[8px] border p-2 transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                      selected
                        ? "border-[var(--focus-ring)] bg-[var(--bg-subtle)]"
                        : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--border-control)]",
                    )}
                  >
                    <img
                      src={avatarUrl(key)}
                      alt={key}
                      className="size-10 rounded-[6px] object-cover"
                    />
                    <span className="text-[11px] font-medium capitalize text-[var(--text-secondary)]">
                      {key}
                    </span>
                    {selected ? (
                      <span className="absolute -top-1.5 -right-1.5 flex size-4 items-center justify-center rounded-full bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]">
                        <RiCheckLine className="size-2.5" aria-hidden="true" />
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center justify-end gap-3 border-t border-[var(--border-subtle)] pt-4">
            <Button
              type="submit"
              variant={saved ? "success" : "primary"}
              leadingIcon={saved ? RiCheckLine : RiSaveLine}
              loading={busy}
              confirmed={saved}
              confirmedLabel="Saved"
            >
              Save changes
            </Button>
          </div>
        </form>
      </Panel>
    </main>
  );
}
