import { useState } from "react";
import { RiCheckLine, RiFileCopyLine } from "@remixicon/react";
import { cx } from "@/utils/cx";
import { Button } from "./Button";

export function CopyButton({
  value,
  label = "Copy",
  size = "xs",
  className,
}: {
  value: string;
  label?: string;
  size?: "xs" | "sm";
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      /* clipboard denied */
    }
  }

  return (
    <Button
      variant={copied ? "success" : "secondary"}
      size={size}
      confirmed={copied}
      confirmedLabel="Copied"
      leadingIcon={copied ? RiCheckLine : RiFileCopyLine}
      onClick={() => void onCopy()}
      className={className}
    >
      {label}
    </Button>
  );
}

export function CodeViewer({
  code,
  title,
  language,
  className,
}: {
  code: string;
  title?: string;
  language?: string;
  className?: string;
}) {
  return (
    <div
      className={cx(
        "overflow-hidden rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]",
        className,
      )}
    >
      {(title || language) ? (
        <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-3 py-2">
          <span className="truncate font-mono text-[12px] font-semibold text-[var(--text-primary)]">
            {title || language}
          </span>
          <CopyButton value={code} />
        </div>
      ) : null}
      <pre className="m-0 overflow-x-auto p-3 font-mono text-[12px] leading-[1.6] text-[var(--text-primary)]">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function UnifiedDiffViewer({
  diff,
  fileName,
  className,
}: {
  diff: string;
  fileName?: string | null;
  className?: string;
}) {
  const lines = diff.replace(/\r\n/g, "\n").split("\n");
  return (
    <div
      className={cx(
        "overflow-hidden rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]",
        className,
      )}
    >
      <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-3 py-2">
        <span className="truncate font-mono text-[12px] font-semibold text-[var(--text-primary)]">
          {fileName || "Unified Patch Diff"}
        </span>
        <CopyButton value={diff} label="Copy diff" />
      </div>
      <div className="overflow-x-auto py-1.5 font-mono text-[12px] leading-[1.6]">
        {lines.map((line, i) => {
          const isAdd = line.startsWith("+") && !line.startsWith("+++");
          const isDel = line.startsWith("-") && !line.startsWith("---");
          const isHunk = line.startsWith("@@");
          return (
            <div
              key={i}
              className={cx(
                "px-3 whitespace-pre",
                isAdd && "bg-[var(--diff-add-bg)] text-[var(--diff-add-ink)]",
                isDel && "bg-[var(--diff-del-bg)] text-[var(--diff-del-ink)]",
                isHunk && "bg-[var(--bg-subtle)] font-semibold text-[var(--text-accent)]",
                !isAdd && !isDel && !isHunk && "text-[var(--text-secondary)]",
              )}
            >
              {line || " "}
            </div>
          );
        })}
      </div>
    </div>
  );
}
