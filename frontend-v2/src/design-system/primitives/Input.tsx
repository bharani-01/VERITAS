import {
  useId,
  useState,
  type InputHTMLAttributes,
  type KeyboardEvent,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { RiCheckLine, RiCloseLine, RiEyeLine, RiEyeOffLine, RiSearchLine } from "@remixicon/react";
import { cx } from "@/utils/cx";

const CONTROL_BASE =
  "w-full rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-surface)] text-[13.5px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] outline-none transition-colors focus:border-[var(--focus-ring)] focus:ring-2 focus:ring-[var(--focus-ring)]/25 disabled:cursor-not-allowed disabled:opacity-55";

export function FormField({
  label,
  htmlFor,
  hint,
  error,
  required,
  children,
  className,
}: {
  label?: string;
  htmlFor?: string;
  hint?: ReactNode;
  error?: string | null;
  required?: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cx("flex flex-col gap-1.5", className)}>
      {label ? (
        <label htmlFor={htmlFor} className="text-[12.5px] font-semibold text-[var(--text-primary)]">
          {label}
          {required ? <span className="ml-1 text-[var(--sev-crit-ink)]" aria-hidden="true">*</span> : null}
        </label>
      ) : null}
      {children}
      {error ? (
        <p role="alert" className="m-0 text-[12px] font-medium text-[var(--sev-crit-ink)]">
          {error}
        </p>
      ) : hint ? (
        <p className="m-0 text-[12px] text-[var(--text-muted)]">{hint}</p>
      ) : null}
    </div>
  );
}

export interface TextFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  hint?: ReactNode;
  error?: string | null;
  mono?: boolean;
}

export function TextField({
  label,
  hint,
  error,
  mono = false,
  id,
  className,
  required,
  ...props
}: TextFieldProps) {
  const autoId = useId();
  const fieldId = id || autoId;
  return (
    <FormField label={label} htmlFor={fieldId} hint={hint} error={error} required={required}>
      <input
        id={fieldId}
        required={required}
        aria-invalid={error ? true : undefined}
        className={cx(
          CONTROL_BASE,
          "h-9 px-3",
          mono && "font-mono text-[12.5px]",
          error && "border-[var(--sev-crit-border)]",
          className,
        )}
        {...props}
      />
    </FormField>
  );
}

export interface PasswordFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  label?: string;
  hint?: ReactNode;
  error?: string | null;
}

export function PasswordField({
  label,
  hint,
  error,
  id,
  className,
  required,
  onKeyDown,
  onKeyUp,
  onBlur,
  ...props
}: PasswordFieldProps) {
  const autoId = useId();
  const fieldId = id || autoId;
  const [visible, setVisible] = useState(false);
  const [capsLock, setCapsLock] = useState(false);

  const handleCaps = (e: KeyboardEvent<HTMLInputElement>) => {
    setCapsLock(e.getModifierState("CapsLock"));
  };

  return (
    <FormField label={label} htmlFor={fieldId} hint={hint} error={error} required={required}>
      <div className="relative flex items-center">
        <input
          id={fieldId}
          type={visible ? "text" : "password"}
          required={required}
          aria-invalid={error ? true : undefined}
          onKeyDown={(e) => {
            handleCaps(e);
            onKeyDown?.(e);
          }}
          onKeyUp={(e) => {
            handleCaps(e);
            onKeyUp?.(e);
          }}
          onBlur={(e) => {
            setCapsLock(false);
            onBlur?.(e);
          }}
          className={cx(
            CONTROL_BASE,
            "h-10 ps-3 pe-20",
            error && "border-[var(--sev-crit-border)]",
            className,
          )}
          {...props}
        />
        <div className="absolute right-2 flex items-center gap-1">
          {capsLock ? (
            <span
              role="status"
              className="rounded-[4px] border border-[var(--sev-med-border)] bg-[var(--sev-med-bg)] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[var(--sev-med-ink)]"
            >
              CAPS
            </span>
          ) : null}
          <button
            type="button"
            aria-label={visible ? "Hide password" : "Show password"}
            aria-pressed={visible}
            onClick={() => setVisible((v) => !v)}
            className="inline-flex size-7 cursor-pointer items-center justify-center rounded-[5px] border border-transparent text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)]"
          >
            {visible ? <RiEyeLine className="size-4" aria-hidden="true" /> : <RiEyeOffLine className="size-4" aria-hidden="true" />}
          </button>
        </div>
      </div>
    </FormField>
  );
}

export function SearchField({
  value,
  onChange,
  placeholder = "Search…",
  ariaLabel,
  className,
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <div
      className={cx(
        "relative flex h-9 min-w-[180px] items-center gap-2 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-surface)] px-2.5 focus-within:border-[var(--focus-ring)] focus-within:ring-2 focus-within:ring-[var(--focus-ring)]/25",
        className,
      )}
    >
      <RiSearchLine className="size-4 shrink-0 text-[var(--text-muted)]" aria-hidden="true" />
      <input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel ?? placeholder}
        className="min-w-0 flex-1 border-0 bg-transparent p-0 text-[13px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
      />
      {value ? (
        <button
          type="button"
          onClick={() => onChange("")}
          aria-label="Clear search"
          className="inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded-[4px] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
        >
          <RiCloseLine className="size-3.5" aria-hidden="true" />
        </button>
      ) : null}
    </div>
  );
}

export interface TextAreaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string;
  hint?: ReactNode;
  error?: string | null;
}

export function TextArea({ label, hint, error, id, className, required, ...props }: TextAreaProps) {
  const autoId = useId();
  const fieldId = id || autoId;
  return (
    <FormField label={label} htmlFor={fieldId} hint={hint} error={error} required={required}>
      <textarea
        id={fieldId}
        required={required}
        aria-invalid={error ? true : undefined}
        className={cx(
          CONTROL_BASE,
          "min-h-[88px] p-3 leading-relaxed",
          error && "border-[var(--sev-crit-border)]",
          className,
        )}
        {...props}
      />
    </FormField>
  );
}

export interface SelectFieldProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  hint?: ReactNode;
  error?: string | null;
}

export function SelectField({ label, hint, error, id, className, children, ...props }: SelectFieldProps) {
  const autoId = useId();
  const fieldId = id || autoId;
  const select = (
    <select
      id={fieldId}
      className={cx(
        CONTROL_BASE,
        "h-9 cursor-pointer px-2.5 font-medium",
        error && "border-[var(--sev-crit-border)]",
        className,
      )}
      {...props}
    >
      {children}
    </select>
  );

  if (!label && !hint && !error) return select;
  return (
    <FormField label={label} htmlFor={fieldId} hint={hint} error={error}>
      {select}
    </FormField>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  description,
  disabled,
  className,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <label
      className={cx(
        "flex cursor-pointer items-start gap-2.5 select-none",
        disabled && "cursor-not-allowed opacity-55",
        className,
      )}
    >
      <button
        type="button"
        role="checkbox"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => !disabled && onChange(!checked)}
        className={cx(
          "mt-0.5 flex size-[18px] shrink-0 cursor-pointer items-center justify-center rounded-[4px] border transition-[background-color,border-color,color,transform] duration-100 active:scale-[0.94] outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)] focus-visible:ring-offset-2",
          checked
            ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)] text-[var(--btn-primary-ink)]"
            : "border-[var(--border-control)] bg-[var(--bg-surface)] text-transparent hover:border-[var(--text-primary)]",
        )}
      >
        <RiCheckLine className="size-3.5" aria-hidden="true" />
      </button>
      <span className="flex flex-col gap-0.5">
        <span className="text-[13px] font-medium text-[var(--text-primary)]">{label}</span>
        {description ? <span className="text-[12px] text-[var(--text-muted)]">{description}</span> : null}
      </span>
    </label>
  );
}

/** Tactile solid-state toggle switch with crisp contrast border in Light & Deep Black. */
export function Switch({
  checked,
  onChange,
  disabled,
  ariaLabel,
  className,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => !disabled && onChange(!checked)}
      className={cx(
        "relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-[6px] border p-0.5 transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus-ring)] focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50",
        checked
          ? "border-[var(--btn-primary-edge)] bg-[var(--btn-primary-bg)]"
          : "border-[var(--border-control)] bg-[var(--bg-subtle)]",
        className,
      )}
    >
      <span
        className={cx(
          "inline-block size-4 rounded-[4px] border transition-transform duration-150",
          checked
            ? "translate-x-5 border-[var(--btn-primary-edge)] bg-[var(--btn-primary-ink)] shadow-xs"
            : "translate-x-0 border-[var(--border-control)] bg-[var(--bg-surface)]",
        )}
      />
    </button>
  );
}
