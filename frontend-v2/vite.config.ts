import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const buildSpa = process.env.VERITAS_BUILD_TARGET === "spa";

const BACKEND_ORIGIN = process.env.VERITAS_API_ORIGIN || "http://127.0.0.1:8000";

function bypassHtmlNavigation(req: { method?: string; url?: string; headers: Record<string, string | string[] | undefined> }) {
  const upgrade = String(req.headers.upgrade || "").toLowerCase();
  if (upgrade === "websocket") return undefined;
  const accept = String(req.headers.accept || "");
  if (req.method === "GET" && accept.includes("text/html")) {
    return req.url || "/index.html";
  }
  return undefined;
}

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(rootDir, "src"),
    },
  },
  build: {
    outDir: buildSpa
      ? path.resolve(rootDir, "../backend/app/web/static/spa")
      : path.resolve(rootDir, "dist"),
    emptyOutDir: true,
    assetsDir: "assets",
  },
  server: {
    port: 5174,
    strictPort: true,
    proxy: {
      "/auth": { target: BACKEND_ORIGIN, changeOrigin: true },
      "/workspace": { target: BACKEND_ORIGIN, changeOrigin: true, ws: true },
      "/public": { target: BACKEND_ORIGIN, changeOrigin: true },
      "/webhooks": { target: BACKEND_ORIGIN, changeOrigin: true },
      "/health": { target: BACKEND_ORIGIN, changeOrigin: true },
      "/admin": {
        target: BACKEND_ORIGIN,
        changeOrigin: true,
        ws: true,
        bypass: bypassHtmlNavigation,
      },
    },
  },
});
