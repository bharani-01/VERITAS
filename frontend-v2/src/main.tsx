import "@fontsource/plus-jakarta-sans/400.css";
import "@fontsource/plus-jakarta-sans/500.css";
import "@fontsource/plus-jakarta-sans/600.css";
import "@fontsource/plus-jakarta-sans/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "@fontsource/jetbrains-mono/600.css";
import "./design-system/globals.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ToastProvider } from "./design-system";
import { applyInterfacePreferences } from "./lib/preferences";
import { applyTheme, readTheme } from "./lib/theme";
import { App } from "./App";

applyTheme(readTheme(), { persist: false });
applyInterfacePreferences();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ToastProvider>
      <App />
    </ToastProvider>
  </StrictMode>,
);
