import { cx } from "@/utils/cx";

export interface BuiSwitchProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  id?: string;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  className?: string;
}

/** Accessible BoardUI toggle switch backed by semantic switch tokens. */
export function BuiSwitch({
  checked,
  onChange,
  disabled = false,
  id,
  ariaLabel,
  ariaLabelledBy,
  className,
}: BuiSwitchProps) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      disabled={disabled}
      onClick={() => {
        if (!disabled) onChange(!checked);
      }}
      style={{
        backgroundImage: checked
          ? "linear-gradient(180deg, var(--color-switch-on-chip-start), var(--color-switch-on-chip-end))"
          : "linear-gradient(180deg, var(--color-switch-off-chip-start), var(--color-switch-off-chip-end))",
      }}
      className={cx(
        "relative inline-flex h-6 w-10.5 shrink-0 cursor-pointer items-center rounded-full border p-0.5 transition-all duration-200 outline-none",
        "focus-visible:ring-2 focus-visible:ring-border-focus-ring focus-visible:ring-offset-2",
        "disabled:cursor-not-allowed disabled:opacity-50",
        checked ? "border-accent-600/80 shadow-xs" : "border-border-button-default shadow-2xs",
        className,
      )}
    >
      <span
        aria-hidden="true"
        className={cx(
          "pointer-events-none block size-4.5 rounded-full shadow-sm transition-transform duration-200 ease-out",
          checked
            ? "translate-x-4.5 bg-control-indicator-background"
            : "translate-x-0 bg-control-indicator-background border border-border-button-default/60",
        )}
      />
    </button>
  );
}
