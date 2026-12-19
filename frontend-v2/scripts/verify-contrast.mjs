import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const tokensPath = path.resolve(here, "../src/design-system/tokens.css");
const css = fs.readFileSync(tokensPath, "utf8");

function extractVars(block) {
  const vars = {};
  for (const match of block.matchAll(/(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;/g)) {
    vars[match[1]] = match[2].toLowerCase();
  }
  return vars;
}

const lightMatch = css.match(/:root,\s*html\[data-theme="light"\]\s*\{([\s\S]*?)\n\}/);
const darkMatch = css.match(/html\.dark,\s*html\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/);

if (!lightMatch || !darkMatch) {
  console.error("Could not locate light/dark token blocks in tokens.css");
  process.exit(1);
}

const themes = {
  "Pure Light": extractVars(lightMatch[1]),
  "Deep Black": extractVars(darkMatch[1]),
};

function hexToRgb(hex) {
  const clean = hex.replace("#", "");
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function luminance(hex) {
  const [r, g, b] = hexToRgb(hex).map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(fg, bg) {
  const l1 = luminance(fg);
  const l2 = luminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

const PAIRS = [
  ["Primary ink on surface", "--text-primary", "--bg-surface", 4.5],
  ["Primary ink on canvas", "--text-primary", "--bg-canvas", 4.5],
  ["Secondary ink on surface", "--text-secondary", "--bg-surface", 4.5],
  ["Muted / TH ink on surface", "--text-muted", "--bg-surface", 4.5],
  ["Muted / TH ink on subtle", "--text-muted", "--bg-subtle", 4.5],
  ["Accent link on surface", "--text-accent", "--bg-surface", 4.5],
  ["Primary button ink/bg", "--btn-primary-ink", "--btn-primary-bg", 4.5],
  ["Secondary button ink/bg", "--btn-secondary-ink", "--btn-secondary-bg", 4.5],
  ["Danger button ink/bg", "--btn-danger-ink", "--btn-danger-bg", 4.5],
  ["Success button ink/bg", "--btn-success-ink", "--btn-success-bg", 4.5],
  ["Ghost button ink/bg", "--btn-ghost-ink", "--btn-ghost-bg", 4.5],
  ["Critical badge ink/bg", "--sev-crit-ink", "--sev-crit-bg", 4.5],
  ["High badge ink/bg", "--sev-high-ink", "--sev-high-bg", 4.5],
  ["Medium badge ink/bg", "--sev-med-ink", "--sev-med-bg", 4.5],
  ["Low badge ink/bg", "--sev-low-ink", "--sev-low-bg", 4.5],
  ["Success badge ink/bg", "--status-ok-ink", "--status-ok-bg", 4.5],
  ["AI badge ink/bg", "--status-ai-ink", "--status-ai-bg", 4.5],
  ["Neutral badge ink/bg", "--status-neutral-ink", "--status-neutral-bg", 4.5],
  ["Control border on surface (UI)", "--border-control", "--bg-surface", 3.0],
];

let failed = false;

for (const [themeName, vars] of Object.entries(themes)) {
  console.log(`\n=== ${themeName} ===`);
  for (const [label, fgKey, bgKey, minRatio] of PAIRS) {
    const fg = vars[fgKey];
    const bg = vars[bgKey];
    if (!fg || !bg) {
      console.error(`MISSING TOKEN: ${label} (${fgKey}, ${bgKey})`);
      failed = true;
      continue;
    }
    const ratio = contrastRatio(fg, bg);
    const ok = ratio >= minRatio;
    if (!ok) failed = true;
    const status = ok ? (ratio >= 7 ? "AAA" : "AA ") : "FAIL";
    console.log(
      `  [${status}] ${label.padEnd(32)} ${fg} / ${bg}  => ${ratio.toFixed(2)}:1 (min ${minRatio}:1)`,
    );
  }
}

if (failed) {
  console.error("\nWCAG Contrast audit FAILED.");
  process.exit(1);
}
console.log("\nAll Pure Light & Deep Black pairs PASSED WCAG 2.1 contrast thresholds.");
