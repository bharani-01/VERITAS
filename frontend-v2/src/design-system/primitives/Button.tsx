import {
  useEffect,
  useRef,
  useState,
  type AnchorHTMLAttributes,
  type ButtonHTMLAttributes,
  type ComponentType,
  type ReactNode,
  type Ref,
} from "react";
import { Link, type LinkProps } from "react-router-dom";
import { RiCheckLine, RiErrorWarningLine, RiLoader4Line } from "@remixicon/react";
import { cx } from "@/utils/cx";
import { directionalIconClass } from "@/utils/directional-icon";

export type ButtonVariant =
  | "primary"
  | "secondary"
  | "danger"
  | "success"
  | "ghost"
  | "outline";
export type ButtonSize = "xs" | "sm" | "md" | "lg";

export type IconComponent = ComponentType<{
  className?: string;
  "aria-hidden"?: boolean | "true" | "false";
}>;

export interface ButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children"> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  iconOnly?: boolean;
  loading?: boolean;
  confirmed?: boolean;
  confirmedLabel?: string;
  pressed?: boolean;
  leadingIcon?: IconComponent;
  trailingIcon?: IconComponent;
  children?: ReactNode;
  ref?: Ref<HTMLButtonElement>;
}

export interface ButtonLinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "children"> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  iconOnly?: boolean;
  leadingIcon?: IconComponent;
  trailingIcon?: IconComponent;
  children?: ReactNode;
  to?: LinkProps["to"];
  ref?: Ref<HTMLAnchorElement>;
}

const ICON_SIZE: Record<ButtonSize, string> = {
  xs: "size-3 shrink-0",
  sm: "size-3.5 shrink-0",
  md: "size-4 shrink-0",
  lg: "size-4.5 shrink-0",
};

function buildButtonClasses({
  variant = "primary",
  size = "md",
  iconOnly = false,
  className,
}: {
  variant?: ButtonVariant;
  size?: ButtonSize;
  iconOnly?: boolean;
  className?: string;
}) {
  return cx(
    "ss-btn",
    `ss-btn--${variant}`,
    iconOnly ? `ss-btn--icon-${size}` : `ss-btn--${size}`,
    className,
  );
}

/** Solid-state tactile push button with physical 3D bevel travel & optional inline confirmed micro-state. */
export function Button({
  variant = "primary",
  size = "md",
  iconOnly = false,
  loading = false,
  confirmed = false,
  confirmedLabel = "Done",
  pressed,
  leadingIcon: Leading,
  trailingIcon: Trailing,
  children,
  className,
  type = "button",
  disabled,
  ref,
  ...props
}: ButtonProps) {
  const isDisabled = Boolean(disabled || loading);
  const resolvedVariant = confirmed ? "success" : variant;

  return (
    <button
      ref={ref}
      type={type}
      disabled={isDisabled}
      data-pressed={pressed ? "true" : undefined}
      className={buildButtonClasses({ variant: resolvedVariant, size, iconOnly, className })}
      {...props}
    >
      {loading ? (
        <RiLoader4Line className={cx(ICON_SIZE[size], "animate-spin")} aria-hidden="true" />
      ) : confirmed ? (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={ICON_SIZE[size]}
          aria-hidden="true"
        >
          <polyline points="20 6 9 17 4 12" className="v-check-draw" />
        </svg>
      ) : Leading ? (
        <Leading className={cx(ICON_SIZE[size], directionalIconClass(Leading))} aria-hidden="true" />
      ) : null}
      {!iconOnly && (confirmed ? confirmedLabel : children) !== undefined && (confirmed ? confirmedLabel : children) !== null ? (
        <span className="inline-flex items-center">{confirmed ? confirmedLabel : children}</span>
      ) : null}
      {!iconOnly && !loading && !confirmed && Trailing ? (
        <Trailing className={cx(ICON_SIZE[size], directionalIconClass(Trailing))} aria-hidden="true" />
      ) : null}
    </button>
  );
}

/**
 * Two-step inline micro-confirmation button.
 * First click arms the button with a 3.2s visual countdown bar; second click fires onConfirm().
 */
export function ConfirmButton({
  label,
  children,
  confirmLabel = "Click to confirm",
  variant = "danger",
  size = "sm",
  leadingIcon: Leading,
  busy = false,
  loading = false,
  disabled = false,
  onConfirm,
  className,
  "aria-label": ariaLabel,
}: {
  label?: string;
  children?: ReactNode;
  confirmLabel?: string;
  variant?: ButtonVariant;
  size?: ButtonSize;
  leadingIcon?: IconComponent;
  busy?: boolean;
  loading?: boolean;
  disabled?: boolean;
  onConfirm: () => void | Promise<void>;
  className?: string;
  "aria-label"?: string;
}) {
  const [armed, setArmed] = useState(false);
  const timerRef = useRef<number | null>(null);
  const isBusy = busy || loading;

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  function arm() {
    setArmed(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setArmed(false), 3200);
  }

  function handleClick() {
    if (isBusy || disabled) return;
    if (!armed) {
      arm();
      return;
    }
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    setArmed(false);
    void onConfirm();
  }

  return (
    <button
      type="button"
      aria-label={ariaLabel}
      disabled={disabled || isBusy}
      onClick={handleClick}
      onBlur={() => {
        if (armed) {
          if (timerRef.current !== null) window.clearTimeout(timerRef.current);
          setArmed(false);
        }
      }}
      className={cx(
        buildButtonClasses({
          variant: armed ? "danger" : variant,
          size,
          className: cx("overflow-hidden", className),
        }),
      )}
    >
      {isBusy ? (
        <RiLoader4Line className={cx(ICON_SIZE[size], "animate-spin")} aria-hidden="true" />
      ) : armed ? (
        <RiErrorWarningLine className={ICON_SIZE[size]} aria-hidden="true" />
      ) : Leading ? (
        <Leading className={ICON_SIZE[size]} aria-hidden="true" />
      ) : (
        <RiCheckLine className="hidden" aria-hidden="true" />
      )}
      <span className="inline-flex items-center gap-1.5">
        {isBusy ? "Working…" : armed ? confirmLabel : (children ?? label)}
      </span>
      {armed && !isBusy ? (
        <span
          aria-hidden="true"
          className="v-confirm-bar absolute inset-x-0 bottom-0 h-[2.5px] bg-white/80"
        />
      ) : null}
    </button>
  );
}

/** Solid-state tactile push link (React Router Link or external anchor). */
export function ButtonLink({
  variant = "primary",
  size = "md",
  iconOnly = false,
  leadingIcon: Leading,
  trailingIcon: Trailing,
  children,
  className,
  to,
  ref,
  ...props
}: ButtonLinkProps) {
  const cls = buildButtonClasses({ variant, size, iconOnly, className });
  const content = (
    <>
      {Leading ? (
        <Leading className={cx(ICON_SIZE[size], directionalIconClass(Leading))} aria-hidden="true" />
      ) : null}
      {!iconOnly && children !== undefined && children !== null ? (
        <span className="inline-flex items-center">{children}</span>
      ) : null}
      {!iconOnly && Trailing ? (
        <Trailing className={cx(ICON_SIZE[size], directionalIconClass(Trailing))} aria-hidden="true" />
      ) : null}
    </>
  );

  if (to !== undefined) {
    return (
      <Link to={to} className={cls} aria-label={props["aria-label"]}>
        {content}
      </Link>
    );
  }

  return (
    <a ref={ref} className={cls} {...props}>
      {content}
    </a>
  );
}
