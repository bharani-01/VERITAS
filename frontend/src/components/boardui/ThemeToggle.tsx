import type { ComponentType } from "react";
import { RiMoonLine, RiSunLine } from "@remixicon/react";
import { applyThemeWithTransition, useThemeMode } from "@/lib/theme";
import { cx } from "@/utils/cx";

export function ThemeToggle({
  collapsed = false,
  appearance = "sidebar-segmented",
  className,
}: {
  collapsed?: boolean;
  appearance?: "segmented" | "sidebar-segmented" | "icon";
  className?: string;
}) {
  const theme = useThemeMode();
  const dark = theme === "dark";

  if (collapsed || appearance === "icon") {
    const Icon = dark ? RiSunLine : RiMoonLine;
    return (
      <button
        type="button"
        aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
        aria-pressed={dark}
        title={dark ? "Light mode" : "Dark mode"}
        onClick={(e) => {
          const origin = e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
          void applyThemeWithTransition(dark ? "light" : "dark", { origin, element: e.currentTarget });
        }}
        className={cx(
          "flex size-9 shrink-0 cursor-pointer items-center justify-center rounded-2lg",
          "text-foreground-icon-secondary transition-colors duration-150 ease",
          "hover:bg-background-secondary-hover hover:text-foreground-icon-primary",
          "outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring",
          className,
        )}
      >
        <Icon className="size-5" aria-hidden />
      </button>
    );
  }

  const options: { mode: "light" | "dark"; label: string; Icon: ComponentType<{ className?: string }> }[] = [
    { mode: "light", label: "Light mode", Icon: RiSunLine },
    { mode: "dark", label: "Dark mode", Icon: RiMoonLine },
  ];

  return (
    <div
      role="group"
      aria-label="Theme"
      className={cx(
        "relative inline-flex w-fit items-center gap-0.5 rounded-full p-0.5",
        appearance === "sidebar-segmented" ? "bg-theme-toggle-sidebar-background" : "bg-background-secondary-default",
        className,
      )}
    >
      <span
        aria-hidden
        className={cx(
          "pointer-events-none absolute top-0.5 start-0.5 size-6 rounded-full shadow-xs transition-transform duration-200 ease",
          appearance === "sidebar-segmented"
            ? "bg-theme-toggle-sidebar-selected-background"
            : "bg-background-primary-default",
          dark && "translate-x-6.5",
        )}
      />
      {options.map(({ mode, label, Icon }) => {
        const selected = theme === mode;
        return (
          <button
            key={mode}
            type="button"
            aria-label={label}
            aria-pressed={selected}
            title={label}
            onClick={(e) => {
              if (selected) return;
              const origin = e.clientX === 0 && e.clientY === 0 ? null : { x: e.clientX, y: e.clientY };
              void applyThemeWithTransition(mode, { origin, element: e.currentTarget });
            }}
            className={cx(
              "relative z-10 grid size-6 cursor-pointer place-items-center rounded-full outline-none transition-colors duration-150 ease",
              "focus-visible:ring-2 focus-visible:ring-border-focus-ring",
              selected ? "text-foreground-icon-primary" : "text-foreground-icon-secondary hover:text-foreground-icon-primary",
            )}
          >
            <Icon className="size-3.5" aria-hidden />
          </button>
        );
      })}
    </div>
  );
}
