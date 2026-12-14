import { sanitizeFindingText } from "./detectionLabels";
import type { Scan } from "./workspace";

export type AiStreamEventPayload =
  | {
      type: "ai_summary_status";
      project_id?: string;
      scan_id?: string;
      stream_id?: string;
      seq?: number;
      stage?: string;
      detail?: string;
      tool_name?: string;
      inspected?: number;
      total_findings?: number;
      saved_fixes?: number;
    }
  | {
      type: "ai_summary_delta";
      project_id?: string;
      scan_id?: string;
      stream_id?: string;
      seq?: number;
      chunk: string;
      reset?: boolean;
    }
  | {
      type: "ai_summary_done";
      project_id?: string;
      scan_id?: string;
      stream_id?: string;
      seq?: number;
      ai_status?: string;
      ai_report?: string | null;
      findings_in_report?: number | null;
      scan?: Scan | null;
    }
  | {
      type: "ai_summary_error";
      stream_id?: string;
      seq?: number;
      detail?: string;
    };

export type AiLiveStreamState = {
  streamId: string | null;
  lastSeq: number;
  streaming: boolean;
  stage: string | null;
  detail: string | null;
  inspected: number | null;
  totalFindings: number | null;
  savedFixes: number | null;
  draftMarkdown: string;
  doneStatus: string | null;
  finalReport: string | null;
  finalScan: Scan | null;
  error: string | null;
};

export function initialAiStreamState(): AiLiveStreamState {
  return {
    streamId: null,
    lastSeq: -1,
    streaming: false,
    stage: null,
    detail: null,
    inspected: null,
    totalFindings: null,
    savedFixes: null,
    draftMarkdown: "",
    doneStatus: null,
    finalReport: null,
    finalScan: null,
    error: null,
  };
}

export function reduceAiStreamState(
  prev: AiLiveStreamState,
  event: AiStreamEventPayload,
): AiLiveStreamState {
  const incomingStreamId = event.stream_id || prev.streamId;
  const isNewStream = Boolean(event.stream_id && prev.streamId && event.stream_id !== prev.streamId);
  const base: AiLiveStreamState = isNewStream ? initialAiStreamState() : prev;
  const seq = typeof event.seq === "number" ? event.seq : base.lastSeq + 1;

  if (!isNewStream && typeof event.seq === "number" && event.seq <= base.lastSeq) {
    return prev;
  }

  if (event.type === "ai_summary_status") {
    return {
      ...base,
      streamId: incomingStreamId,
      lastSeq: seq,
      streaming: event.stage !== "done",
      stage: event.stage ?? base.stage,
      detail: event.detail ? sanitizeFindingText(event.detail) : base.detail,
      inspected: typeof event.inspected === "number" ? event.inspected : base.inspected,
      totalFindings: typeof event.total_findings === "number" ? event.total_findings : base.totalFindings,
      savedFixes: typeof event.saved_fixes === "number" ? event.saved_fixes : base.savedFixes,
      error: null,
    };
  }

  if (event.type === "ai_summary_delta") {
    const nextRaw = event.reset ? event.chunk || "" : `${base.draftMarkdown}${event.chunk || ""}`;
    const hasDraft = Boolean(nextRaw.trim());
    return {
      ...base,
      streamId: incomingStreamId,
      lastSeq: seq,
      streaming: true,
      stage: hasDraft ? "streaming" : base.stage,
      detail: hasDraft ? (base.detail || "Streaming executive security report…") : base.detail,
      draftMarkdown: nextRaw,
      error: null,
    };
  }

  if (event.type === "ai_summary_done") {
    const cleanFinal = event.ai_report?.trim() ? sanitizeFindingText(event.ai_report.trim()) : base.draftMarkdown;
    return {
      ...base,
      streamId: incomingStreamId,
      lastSeq: seq,
      streaming: false,
      stage: "done",
      detail: null,
      draftMarkdown: cleanFinal || base.draftMarkdown,
      doneStatus: event.ai_status ?? "ok",
      finalReport: cleanFinal || null,
      finalScan: event.scan ?? null,
      error: null,
    };
  }

  if (event.type === "ai_summary_error") {
    return {
      ...base,
      streamId: incomingStreamId,
      lastSeq: seq,
      streaming: false,
      error: event.detail || "Could not generate AI Executive Summary.",
    };
  }

  return base;
}

export async function consumeAiSummaryStream(
  url: string,
  options: {
    signal?: AbortSignal;
    onEvent: (event: AiStreamEventPayload) => void;
  },
): Promise<{
  ai_status?: string;
  ai_report?: string | null;
  scan?: Scan | null;
}> {
  const response = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
    signal: options.signal,
    headers: {
      Accept: "text/event-stream",
      "Content-Type": "application/json",
    },
  });

  if (!response.ok) {
    const errJson = (await response.json().catch(() => ({}))) as { detail?: unknown };
    const msg =
      typeof errJson.detail === "string"
        ? errJson.detail
        : Array.isArray(errJson.detail)
          ? errJson.detail.map((d: { msg?: string } | string) => (typeof d === "string" ? d : d.msg || String(d))).join(" ")
          : "Could not generate AI Executive Summary.";
    throw new Error(msg);
  }

  const ctype = (response.headers.get("content-type") || "").toLowerCase();
  if (!ctype.includes("text/event-stream") || !response.body) {
    const data = (await response.json().catch(() => ({}))) as {
      ai_status?: string;
      ai_report?: string | null;
      scan?: Scan | null;
    };
    options.onEvent({
      type: "ai_summary_done",
      ai_status: data.ai_status,
      ai_report: data.ai_report ?? data.scan?.summary?.ai_report ?? null,
      scan: data.scan ?? null,
    });
    return data;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let doneResult: { ai_status?: string; ai_report?: string | null; scan?: Scan | null } = {};
  let streamError: string | null = null;

  const dispatchFrame = (rawFrame: string) => {
    const lines = rawFrame.split(/\r?\n/);
    let eventName = "message";
    const dataLines: string[] = [];

    for (const rawLine of lines) {
      if (!rawLine || rawLine.startsWith(":")) continue;
      if (rawLine.startsWith("event:")) {
        eventName = rawLine.slice(6).trim();
      } else if (rawLine.startsWith("data:")) {
        dataLines.push(rawLine.slice(5).trimStart());
      }
    }
    if (!dataLines.length) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
    } catch {
      return;
    }

    if (eventName === "status") {
      options.onEvent({
        type: "ai_summary_status",
        ...(parsed as Omit<Extract<AiStreamEventPayload, { type: "ai_summary_status" }>, "type">),
      });
    } else if (eventName === "delta") {
      options.onEvent({
        type: "ai_summary_delta",
        ...(parsed as Omit<Extract<AiStreamEventPayload, { type: "ai_summary_delta" }>, "type">),
      });
    } else if (eventName === "done") {
      const doneEv: Extract<AiStreamEventPayload, { type: "ai_summary_done" }> = {
        type: "ai_summary_done",
        ...(parsed as Omit<Extract<AiStreamEventPayload, { type: "ai_summary_done" }>, "type">),
      };
      doneResult = {
        ai_status: doneEv.ai_status,
        ai_report: doneEv.ai_report ?? doneEv.scan?.summary?.ai_report ?? null,
        scan: doneEv.scan ?? null,
      };
      options.onEvent(doneEv);
    } else if (eventName === "error") {
      const errMsg = typeof parsed.detail === "string" ? parsed.detail : "AI generation failed.";
      streamError = errMsg;
      options.onEvent({
        type: "ai_summary_error",
        stream_id: typeof parsed.stream_id === "string" ? parsed.stream_id : undefined,
        seq: typeof parsed.seq === "number" ? parsed.seq : undefined,
        detail: errMsg,
      });
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let splitIdx = buffer.indexOf("\n\n");
    while (splitIdx !== -1) {
      const frame = buffer.slice(0, splitIdx);
      buffer = buffer.slice(splitIdx + 2);
      dispatchFrame(frame);
      splitIdx = buffer.indexOf("\n\n");
    }
  }
  if (buffer.trim()) {
    dispatchFrame(buffer);
  }
  if (streamError) {
    throw new Error(streamError);
  }
  return doneResult;
}
