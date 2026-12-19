import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import {
  RiCheckboxCircleFill,
  RiCloseLine,
  RiErrorWarningFill,
  RiInformationFill,
} from "@remixicon/react";
import { cx } from "@/utils/cx";

type ToastTone = "success" | "error" | "info";
type ToastItem = { id: number; message: string; tone: ToastTone };

type ToastCtx = {
  push: (message: string, tone?: ToastTone) => void;
};

const ToastContext = createContext<ToastCtx>({ push: () => {} });

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const push = useCallback((message: string, tone: ToastTone = "info") => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setItems((prev) => [...prev.slice(-3), { id, message, tone }]);
    window.setTimeout(() => {
      setItems((prev) => prev.filter((item) => item.id !== id));
    }, 3600);
  }, []);

  const dismiss = useCallback((id: number) => {
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  return (
    <ToastContext.Provider value={{ push }}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed right-4 bottom-4 z-[90] flex max-w-sm flex-col gap-2"
      >
        {items.map((item) => {
          const toneStyle =
            item.tone === "success"
              ? "border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-ink)]"
              : item.tone === "error"
                ? "border-[var(--sev-crit-border)] bg-[var(--sev-crit-bg)] text-[var(--sev-crit-ink)]"
                : "border-[var(--sev-low-border)] bg-[var(--sev-low-bg)] text-[var(--sev-low-ink)]";
          const Icon =
            item.tone === "success"
              ? RiCheckboxCircleFill
              : item.tone === "error"
                ? RiErrorWarningFill
                : RiInformationFill;

          return (
            <div
              key={item.id}
              role="status"
              className={cx(
                "v-toast-enter pointer-events-auto relative flex items-center justify-between gap-3 overflow-hidden rounded-[8px] border px-3.5 py-2.5 text-[13px] font-semibold shadow-[var(--shadow-float)]",
                toneStyle,
              )}
            >
              <span className="flex items-center gap-2">
                <Icon className="size-4 shrink-0" aria-hidden="true" />
                <span>{item.message}</span>
              </span>
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                aria-label="Dismiss notification"
                className="inline-flex size-6 shrink-0 cursor-pointer items-center justify-center rounded-[4px] opacity-80 hover:opacity-100"
              >
                <RiCloseLine className="size-4" aria-hidden="true" />
              </button>
              <span
                aria-hidden="true"
                className="v-toast-progress absolute inset-x-0 bottom-0 h-[2px] bg-current opacity-45"
              />
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
