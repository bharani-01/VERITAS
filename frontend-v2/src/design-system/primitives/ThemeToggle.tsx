import type { ComponentType } from "react";
import { RiComputerLine, RiMoonLine, RiSunLine } from "@remixicon/react";
import {
  applyThemeWithTransition,
  cycleTheme,
  themeLabel,
  useThemeMode,
  useThemePreference,
  type ThemeId,
} from "@/lib/theme";
import { cx } from "@/utils/cx";

const OPTIONS: {
  mode: ThemeId;
  label: string;
  hint: string;
  Icon: ComponentType<{ className?: string }>;
}[] = [
  { mode: "system", label: "System", hint: "Match OS preference", Icon: RiComputerLine },
  { mode: "light", label: "Pure Light", hint: "Lab White canvas", Icon: RiSunLine },
  { mode: "dark", label: "Deep Black", hint: "Obsidian #000000", Icon: RiMoonLine },
];

export function ThemeToggle({
  appearance = "segmented",
  collapsed = false,
  className,
}: {
  appearance?: "segmented" | "icon" | "cards";
  collapsed?: boolean;
  className?: string;
}) {
  const preference = useThemePreference();
  const resolved = useThemeMode();

  if (collapsed || appearance === "icon") {
    const active = OPTIONS.find((o) => o.mode === preference) ?? OPTIONS[0];
    const Icon = active.Icon;
    const nextPref: ThemeId =
      preference === "system" ? "light" : preference === "light" ? "dark" : "system";
    return (
      <button
        type="button"
        aria-label={`Theme: ${themeLabel(preference)} (click to cycle)`}
        title={`Theme: ${themeLabel(preference)} (${resolved === "dark" ? "Deep Black" : "Pure Light"})`}
        onClick={(e) => {
          const origin = e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
          void applyThemeWithTransition(nextPref, { origin, element: e.currentTarget }).catch(() => {
            cycleTheme(preference);
          });
        }}
        className={cx(
          "ss-btn ss-btn--secondary ss-btn--icon-sm",
          className,
        )}
      >
        <Icon className="size-4" aria-hidden="true" />
      </button>
    );
  }

  if (appearance === "cards") {
    return (
      <div
        role="radiogroup"
        aria-label="Appearance theme"
        className={cx("grid w-full grid-cols-1 gap-3 sm:grid-cols-3", className)}
      >
        {OPTIONS.map(({ mode, label, hint, Icon }) => {
          const selected = preference === mode;
          return (
            <button
              key={mode}
              type="button"
              role="radio"
              aria-checked={selected}
              onClick={(e) => {
                if (selected) return;
                const origin = e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
                void applyThemeWithTransition(mode, { origin, element: e.currentTarget });
              }}
              className={cx(
                "flex cursor-pointer flex-col gap-2.5 rounded-[7px] border p-3 text-left transition-[border-color,background-color,transform] duration-100 active:scale-[0.985] outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
                selected
                  ? "border-[var(--accent)] bg-[var(--bg-active-row)]"
                  : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--border-control)]",
              )}
            >
              {/* Wireframe swatch */}
              <div
                aria-hidden="true"
                className={cx(
                  "h-14 w-full overflow-hidden rounded-[5px] border p-2",
                  mode === "light"
                    ? "border-[#e4e4e7] bg-[#fafafa]"
                    : mode === "dark"
                      ? "border-[#222226] bg-[#000000]"
                      : "border-[var(--border-subtle)] bg-gradient-to-r from-[#fafafa] 50% to-[#000000] 50%",
                )}
              >
                <div className="flex h-full gap-1.5">
                  <div
                    className={cx(
                      "w-5 rounded-[3px] border",
                      mode === "dark"
                        ? "border-[#222c3c] bg-[#080b10]"
                        : "border-[#cbd5e1] bg-white",
                    )}
                  />
                  <div className="flex flex-1 flex-col gap-1">
                    <div
                      className={cx(
                        "h-2 w-2/3 rounded-[2px]",
                        mode === "dark" ? "bg-[#f4f7fb]/80" : "bg-[#060a13]/80",
                      )}
                    />
                    <div
                      className={cx(
                        "flex-1 rounded-[3px] border",
                        mode === "dark"
                          ? "border-[#222c3c] bg-[#0f141d]"
                          : "border-[#cbd5e1] bg-white",
                      )}
                    />
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span
                  className={cx(
                    "flex size-7 shrink-0 items-center justify-center rounded-[5px] border",
                    selected
                      ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
                      : "border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]",
                  )}
                >
                  <Icon className="size-4" aria-hidden="true" />
                </span>
                <div className="flex min-w-0 flex-col">
                  <span className="text-[13px] font-semibold text-[var(--text-primary)]">{label}</span>
                  <span className="truncate text-[11.5px] text-[var(--text-muted)]">{hint}</span>
                </div>
              </div>
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div
      role="group"
      aria-label="Theme selector"
      className={cx(
        "inline-flex items-center gap-0.5 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-subtle)] p-[3px]",
        className,
      )}
    >
      {OPTIONS.map(({ mode, label, Icon }) => {
        const selected = preference === mode;
        return (
          <button
            key={mode}
            type="button"
            aria-label={`${label} theme`}
            aria-pressed={selected}
            title={label}
            onClick={(e) => {
              if (selected) return;
              const origin = e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
              void applyThemeWithTransition(mode, { origin, element: e.currentTarget });
            }}
            className={cx(
              "inline-flex h-6 cursor-pointer items-center gap-1 rounded-[4px] border px-2 text-[11.5px] font-semibold transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)]",
              selected
                ? "border-[var(--border-control)] bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs"
                : "border-transparent bg-transparent text-[var(--text-muted)] hover:text-[var(--text-primary)]",
            )}
          >
            <Icon className="size-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden sm:inline">{mode === "system" ? "Auto" : mode === "light" ? "Light" : "Black"}</span>
          </button>
        );
      })}
    </div>
  );
}
