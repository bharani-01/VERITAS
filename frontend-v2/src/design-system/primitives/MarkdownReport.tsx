import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { normalizeAiReportMarkdown } from "@/lib/normalizeAiReportMarkdown";
import { cx } from "@/utils/cx";

export function MarkdownReport({
  content,
  className,
}: {
  content: string;
  className?: string;
}) {
  const normalized = normalizeAiReportMarkdown(content);
  return (
    <div className={cx("v-markdown", className)}>
      <Markdown remarkPlugins={[remarkGfm]}>{normalized}</Markdown>
    </div>
  );
}
