import type { ReactNode } from "react";
import { Dialog, Heading, Modal as AriaModal, ModalOverlay } from "react-aria-components";
import { RiCloseLine } from "@remixicon/react";
import { cx } from "@/utils/cx";
import { Button } from "./Button";

export function Modal({
  open,
  onOpenChange,
  title,
  subtitle,
  badge,
  size = "md",
  children,
  footer,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  subtitle?: ReactNode;
  badge?: ReactNode;
  size?: "sm" | "md" | "lg" | "xl";
  children: ReactNode;
  footer?: ReactNode;
}) {
  const maxWidth =
    size === "sm"
      ? "max-w-md"
      : size === "lg"
        ? "max-w-3xl"
        : size === "xl"
          ? "max-w-5xl"
          : "max-w-xl";

  return (
    <ModalOverlay
      isOpen={open}
      onOpenChange={onOpenChange}
      isDismissable
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-[3px]"
    >
      <AriaModal
        className={cx(
          "w-full overflow-hidden rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--shadow-float)] outline-none",
          maxWidth,
        )}
      >
        <Dialog className="flex max-h-[90vh] flex-col outline-none">
          {({ close }) => (
            <>
              <div className="flex items-start justify-between gap-3 border-b border-[var(--border-subtle)] px-5 py-4">
                <div className="flex min-w-0 flex-col gap-1">
                  {badge ? <div className="mb-0.5">{badge}</div> : null}
                  <Heading slot="title" className="m-0 text-[16px] font-bold text-[var(--text-primary)]">
                    {title}
                  </Heading>
                  {subtitle ? (
                    <p className="m-0 text-[12.5px] text-[var(--text-muted)]">{subtitle}</p>
                  ) : null}
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  iconOnly
                  leadingIcon={RiCloseLine}
                  aria-label="Close dialog"
                  className="shrink-0"
                  onClick={close}
                />
              </div>

              <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>

              {footer ? (
                <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 px-5 py-3.5">
                  {footer}
                </div>
              ) : null}
            </>
          )}
        </Dialog>
      </AriaModal>
    </ModalOverlay>
  );
}

/** Accessible confirmation modal replacing browser window.confirm() dialogs. */
export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  variant = "danger",
  busy = false,
  onConfirm,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: "primary" | "danger" | "success";
  busy?: boolean;
  onConfirm: () => void;
  children?: ReactNode;
}) {
  return (
    <Modal
      open={open}
      onOpenChange={(next) => {
        if (!busy) onOpenChange(next);
      }}
      title={title}
      size="sm"
      footer={
        <>
          <Button variant="secondary" disabled={busy} onClick={() => onOpenChange(false)}>
            {cancelLabel}
          </Button>
          <Button variant={variant} loading={busy} onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3 text-[13.5px] text-[var(--text-secondary)]">
        {description ? <p className="m-0 leading-relaxed">{description}</p> : null}
        {children}
      </div>
    </Modal>
  );
}

/** Right-side slide-over drawer for deep finding inspection or details. */
export function SlideDrawer({
  open,
  onOpenChange,
  title,
  subtitle,
  children,
  footer,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
}) {
  return (
    <ModalOverlay
      isOpen={open}
      onOpenChange={onOpenChange}
      isDismissable
      className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-[3px]"
    >
      <AriaModal className="h-full w-full max-w-2xl border-l border-[var(--border-control)] bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--shadow-float)] outline-none">
        <Dialog className="flex h-full flex-col outline-none">
          {({ close }) => (
            <>
              <div className="flex items-start justify-between gap-3 border-b border-[var(--border-subtle)] px-5 py-4">
                <div className="min-w-0">
                  <Heading slot="title" className="m-0 text-[16px] font-bold text-[var(--text-primary)]">
                    {title}
                  </Heading>
                  {subtitle ? (
                    <p className="m-0 mt-0.5 text-[12.5px] text-[var(--text-muted)]">{subtitle}</p>
                  ) : null}
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  iconOnly
                  leadingIcon={RiCloseLine}
                  aria-label="Close drawer"
                  onClick={close}
                />
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
              {footer ? (
                <div className="flex items-center justify-end gap-2.5 border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 px-5 py-3.5">
                  {footer}
                </div>
              ) : null}
            </>
          )}
        </Dialog>
      </AriaModal>
    </ModalOverlay>
  );
}
