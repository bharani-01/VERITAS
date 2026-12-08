import { useEffect, useRef } from "react";
import type { Scan } from "./workspace";

export type WorkspaceWsScanEvent = {
  type: "scan_updated";
  project_id: string;
  scan_id: string;
  scan: Scan;
};

export function useWorkspaceWs(
  enabled: boolean,
  onScanUpdate: (scan: Scan) => void,
): void {
  const cbRef = useRef(onScanUpdate);
  cbRef.current = onScanUpdate;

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
