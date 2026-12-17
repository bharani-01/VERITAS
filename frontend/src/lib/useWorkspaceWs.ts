import { useEffect, useRef } from "react";
import type { AiStreamEventPayload } from "./aiStream";
import type { AppNotificationItem, Scan } from "./workspace";

export type WorkspaceWsAiEvent = Extract<
  AiStreamEventPayload,
  { type: "ai_summary_status" | "ai_summary_delta" | "ai_summary_done" }
> & {
  project_id: string;
  scan_id: string;
};

export type WorkspaceWsNotificationEvent =
  | {
      type: "notification_created";
      notification: AppNotificationItem;
      unread_count: number;
    }
  | {
      type: "notifications_unread_count";
      unread_count: number;
    }
  | {
      type: "project_members_updated";
      project_id: string;
    };

export type WorkspaceWsScanEvent =
  | {
      type: "scan_updated";
      project_id: string;
      scan_id: string;
      scan: Scan;
    }
  | WorkspaceWsAiEvent
  | WorkspaceWsNotificationEvent;

export function useWorkspaceWs(
  enabled: boolean,
  onScanUpdate: (scan: Scan) => void,
  onAiEvent?: (event: WorkspaceWsAiEvent) => void,
  onWorkspaceEvent?: (event: WorkspaceWsNotificationEvent) => void,
): void {
  const cbRef = useRef(onScanUpdate);
  const aiCbRef = useRef(onAiEvent);
  const extraCbRef = useRef(onWorkspaceEvent);
  useEffect(() => {
    cbRef.current = onScanUpdate;
    aiCbRef.current = onAiEvent;
    extraCbRef.current = onWorkspaceEvent;
  });

  useEffect(() => {
    if (!enabled) return;
    let socket: WebSocket | null = null;
    let pingTimer: number | undefined;
    let reconnectTimer: number | undefined;
    let disposed = false;

    function connect() {
      if (disposed) return;
      try {
        const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        const wsUrl = `${protocol}//${window.location.host}/workspace/ws`;
        socket = new WebSocket(wsUrl);

        socket.onopen = () => {
          if (disposed) {
            socket?.close();
            return;
          }
          pingTimer = window.setInterval(() => {
            if (socket?.readyState === WebSocket.OPEN) {
              socket.send("ping");
            }
          }, 25000);
        };

        socket.onmessage = (event) => {
          if (disposed) return;
          try {
            const msg = JSON.parse(event.data) as WorkspaceWsScanEvent;
            if (msg.type === "scan_updated" && msg.scan) {
              cbRef.current(msg.scan);
            } else if (
              msg.type === "ai_summary_status" ||
              msg.type === "ai_summary_delta" ||
              msg.type === "ai_summary_done"
            ) {
              aiCbRef.current?.(msg);
            } else if (
              msg.type === "notification_created" ||
              msg.type === "notifications_unread_count" ||
              msg.type === "project_members_updated"
            ) {
              extraCbRef.current?.(msg);
            }
          } catch {
            // ignore non-json
          }
        };

        socket.onclose = () => {
          window.clearInterval(pingTimer);
          if (!disposed) {
            reconnectTimer = window.setTimeout(connect, 3000);
          }
        };

        socket.onerror = () => {
          socket?.close();
        };
      } catch {
        if (!disposed) {
          reconnectTimer = window.setTimeout(connect, 3000);
        }
      }
    }

    connect();

    return () => {
      disposed = true;
      window.clearInterval(pingTimer);
      window.clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, [enabled]);
}
