import { useRef, useState, type Key, type ReactNode } from "react";
import { Menu, MenuItem, MenuTrigger, Popover, Separator } from "react-aria-components";
import { cx } from "@/utils/cx";
import type { IconComponent } from "./Button";

export type ActionMenuItem =
  | {
      type?: "item";
      id: string;
      label: string;
      icon?: IconComponent;
      tone?: "default" | "danger";
      disabled?: boolean;
    }
  | {
      type: "separator";
      id: string;
    };

/** Accessible React Aria dropdown action menu supporting custom Button triggers cleanly. */
export function ActionMenu({
  trigger,
  items,
  onAction,
  placement = "bottom end",
  ariaLabel = "Actions",
}: {
  trigger: ReactNode;
  items: ActionMenuItem[];
  onAction: (id: string) => void;
  placement?: "bottom end" | "bottom start" | "top end" | "top start";
  ariaLabel?: string;
}) {
  const [open, setOpen] = useState(false);
  const triggerWrapRef = useRef<HTMLSpanElement>(null);

  return (
    <MenuTrigger isOpen={open} onOpenChange={setOpen}>
      <span
        ref={triggerWrapRef}
        className="inline-flex"
        onClick={(e) => {
          const btn = (e.target as HTMLElement | null)?.closest("button");
          if (btn && (btn as HTMLButtonElement).disabled) return;
          e.stopPropagation();
          setOpen((v) => !v);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" && !open) {
            e.preventDefault();
            setOpen(true);
          }
        }}
      >
        {trigger}
      </span>
      <Popover
        triggerRef={triggerWrapRef}
        isOpen={open}
        onOpenChange={setOpen}
        placement={placement}
        className="z-50 min-w-[190px] rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] p-1.5 shadow-[var(--shadow-float)] outline-none"
      >
        <Menu
          aria-label={ariaLabel}
          onAction={(key: Key) => {
            setOpen(false);
            onAction(String(key));
          }}
          className="flex flex-col gap-0.5 outline-none"
        >
          {items.map((item) => {
            if (item.type === "separator") {
              return <Separator key={item.id} className="my-1 h-px bg-[var(--border-subtle)]" />;
            }
            const Icon = item.icon;
            const danger = item.tone === "danger";
            return (
              <MenuItem
                key={item.id}
                id={item.id}
                isDisabled={item.disabled}
                className={({ isFocused, isDisabled }) =>
                  cx(
                    "flex cursor-pointer items-center gap-2 rounded-[5px] px-2.5 py-2 text-[13px] font-medium outline-none select-none",
                    danger ? "text-[var(--sev-crit-ink)]" : "text-[var(--text-primary)]",
                    isFocused && (danger ? "bg-[var(--sev-crit-bg)]" : "bg-[var(--bg-subtle)]"),
                    isDisabled && "cursor-not-allowed opacity-45",
                  )
                }
              >
                {Icon ? <Icon className="size-4 shrink-0" aria-hidden="true" /> : null}
                <span>{item.label}</span>
              </MenuItem>
            );
          })}
        </Menu>
      </Popover>
    </MenuTrigger>
  );
}
