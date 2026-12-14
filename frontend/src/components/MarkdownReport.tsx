import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { normalizeAiReportMarkdown } from "../lib/normalizeAiReportMarkdown";

type Props = {
  source: string;
  className?: string;
  isStreaming?: boolean;
};

/** Renders AI / exported markdown safely as React elements (no raw HTML). */
export function MarkdownReport({ source, className, isStreaming = false }: Props) {
  const md = normalizeAiReportMarkdown(source);
  if (!md) return null;

  return (
    <div className={`md-report ${className || ""}`.trim()}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: ({ href, children }) => (
            <a href={href} target="_blank" rel="noopener noreferrer">
              {children}
            </a>
          ),
        }}
      >
        {md}
      </ReactMarkdown>
      {isStreaming ? (
        <div className="veritas-stream-cursor" aria-live="polite">
          <span className="veritas-stream-caret" aria-hidden />
          <span>Streaming tokens…</span>
        </div>
      ) : null}
    </div>
  );
}
