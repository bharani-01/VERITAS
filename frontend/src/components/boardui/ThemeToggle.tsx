import type { ComponentType } from "react";
import { RiComputerLine, RiMoonLine, RiSunLine } from "@remixicon/react";
import { applyThemeWithTransition, cycleTheme, themeLabel, useThemeMode, useThemePreference, type ThemeId } from "@/lib/theme";
import { cx } from "@/utils/cx";

const THEME_OPTIONS: {
  mode: ThemeId;
  label: string;
  description: string;
  Icon: ComponentType<{ className?: string }>;
}[] = [
  { mode: "system", label: "System", description: "Match device setting", Icon: RiComputerLine },
  { mode: "light", label: "Light", description: "Bright workspace", Icon: RiSunLine },
  { mode: "dark", label: "Dark", description: "Low-glare dark canvas", Icon: RiMoonLine },
];

export function ThemeToggle({
  collapsed = false,
  appearance = "sidebar-segmented",
  className,
}: {
  collapsed?: boolean;
  appearance?: "segmented" | "sidebar-segmented" | "icon" | "labeled";
  className?: string;
}) {
  const preference = useThemePreference();
  const resolved = useThemeMode();
  const dark = resolved === "dark";

  if (collapsed || appearance === "icon") {
    const activeOpt = THEME_OPTIONS.find((o) => o.mode === preference) ?? THEME_OPTIONS[0];
    const Icon = activeOpt.Icon;
    const nextPref = preference === "system" ? "light" : preference === "light" ? "dark" : "system";
    return (
      <button
        type="button"
        aria-label={`Theme: ${themeLabel(preference)} (click to switch)`}
        title={`Theme: ${themeLabel(preference)} (${dark ? "Dark" : "Light"})`}
        onClick={(e) => {
          const origin = e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
          void applyThemeWithTransition(nextPref, { origin, element: e.currentTarget }).catch(() => {
            cycleTheme(preference);
          });
        }}
        className={cx(
          "flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-lg",
          "text-foreground-icon-secondary transition-colors duration-150 ease",
          "hover:bg-background-secondary-hover hover:text-foreground-icon-primary",
          "outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
          className,
        )}
      >
        <Icon className="size-4" aria-hidden />
      </button>
    );
  }

  if (appearance === "labeled") {
    return (
      <div
        role="radiogroup"
        aria-label="Appearance theme"
        className={cx("grid w-full grid-cols-1 gap-2 sm:grid-cols-3", className)}
      >
        {THEME_OPTIONS.map(({ mode, label, description, Icon }) => {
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
                "flex cursor-pointer items-center gap-2.5 rounded-xl border px-3 py-2.5 text-start transition-all duration-150 outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
                selected
                  ? "border-accent-500 bg-background-primary-default text-text-primary shadow-xs"
                  : "border-separator-border bg-background-primary-default/55 text-text-secondary hover:border-border-button-hover hover:text-text-primary",
              )}
            >
              <span
                className={cx(
                  "flex size-7 shrink-0 items-center justify-center rounded-lg",
                  selected
                    ? "bg-accent-500 text-white"
                    : "bg-background-tertiary-default text-foreground-icon-secondary",
                )}
              >
                <Icon className="size-4" aria-hidden />
              </span>
              <span className="flex min-w-0 flex-col">
                <span className="text-body-medium text-text-primary">{label}</span>
                <span className="truncate text-caption-1-regular text-text-tertiary">{description}</span>
              </span>
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div
      role="group"
      aria-label="Theme"
      className={cx(
        "relative inline-flex w-fit items-center gap-0.5 rounded-full p-0.5",
        appearance === "sidebar-segmented" ? "bg-theme-toggle-sidebar-background" : "bg-background-secondary-default border border-separator-border",
        className,
      )}
    >
      {THEME_OPTIONS.map(({ mode, label, Icon }) => {
        const selected = preference === mode;
        return (
          <button
            key={mode}
            type="button"
            aria-label={`${label} theme`}
            aria-pressed={selected}
            title={`${label} theme`}
            onClick={(e) => {
              if (selected) return;
              const origin = e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
              void applyThemeWithTransition(mode, { origin, element: e.currentTarget });
            }}
            className={cx(
              "relative z-10 grid size-6 cursor-pointer place-items-center rounded-full outline-none transition-all duration-150 ease",
              "focus-visible:ring-2 focus-visible:ring-border-focus-ring",
              selected
                ? appearance === "sidebar-segmented"
                  ? "bg-theme-toggle-sidebar-selected-background text-foreground-icon-primary shadow-xs"
                  : "bg-background-primary-default text-foreground-icon-primary shadow-xs"
                : "text-foreground-icon-secondary hover:text-foreground-icon-primary",
            )}
          >
            <Icon className="size-3.5" aria-hidden />
          </button>
        );
      })}
    </div>
  );
}
