# Design system

## Direction

**BoardUI Marketing Dashboard aesthetic calibrated for developer-console density (Light + Dark mode)** — built on Tailwind v4 CSS tokens (`boardui-theme.css`, `boardui-typography.css`, `boardui-globals.css`), compact floating `rounded-2xl` collapsible sidebars (`220px` expanded / `56px` rail), clean `#ffffff` / `#121212` canvases, `#f7f7f7` / `#171717` metric and analytics cards, inset summary sub-tiles, gradient blue primary actions (`32px` standard height), semantic delta/severity chips, bordered `rounded-xl`/`rounded-2xl` data tables (`8px 12px` cell padding), horizontal `.admin-tabs-bar` view switchers (zero double-sidebars), and View Transition circular Light/Dark switching.

## Surfaces & Navigation Boundaries

| Area | Path | Ownership |
|------|------|-----------|
| Auth & Shared Reports | `/`, `/signup`, `/forgot`, `/reset`, `/verify`, `/report/:token` | `frontend/src/components/AuthShell.tsx`, `frontend/src/styles/auth-redesign.css`, `frontend/src/pages/` |
| Admin | `/admin/`, `/admin/directory`, `/admin/directory/:userId`, `/admin/files`, `/admin/audit`, `/admin/security`, `/admin/profile`, `/admin/settings` | `frontend/src/admin/` (`AdminShell.tsx`, `AdminNav.tsx`) |
| User | `/user/`, `/user/projects`, `/user/projects/new`, `/user/projects/:projectId`, `/user/projects/:projectId/scans/:scanId`, `/user/profile`, `/user/settings` | `frontend/src/user/` (`UserShell.tsx`, `UserNav.tsx`) |

- Admin (`/admin/`) and User (`/user/`) maintain separate navigation components (`AdminNav` and `UserNav`) and separate shell layouts (`AdminShell` and `UserShell`).
- Shared UI building blocks live in `frontend/src/components/` and `frontend/src/components/boardui/` (`Button.tsx`, `Chip.tsx`, `MarketingWidgets.tsx`, `ThemeToggle.tsx`), along with shared `lib/` helpers.

## Tokens & Stylesheets

- **Typography**: Self-hosted `Inter Variable` (`--font-sans`) calibrated to dense developer-console scale (`13px` / `0.8125rem` `body`, `12px` `body-2`, `11px` `caption-1`, `16px` `title-3`, `18px` `title-2` page titles, `20px` `title-1` KPIs, `24px` `display-4`) alongside monospace system stack (`--font-mono`) for commits, fingerprints, IPs, and rule IDs. Public auth screens (`AuthShell.tsx` + `auth-redesign.css`) pair self-hosted `Plus Jakarta Sans Variable` and `JetBrains Mono Variable` inside a split obsidian-showcase (`#131519`) + high-contrast credential sheet layout with interactive VERITAS studio mockups (`frontend/src/assets/auth-mockup-*.jpg`).
- **BoardUI Semantic Tokens** (`frontend/src/styles/boardui-theme.css`):
  - Canvas & surfaces: `--color-background-canvas`, `--color-background-primary-default`, `--color-background-secondary-default`, `--color-background-inner-default`, `--color-stat-card-icon-background`.
  - Borders & elevation: `--color-border-table`, `--color-border-button-default`, `--color-separator-border`, `--shadow-sidebar`, `--shadow-nav-selected`, `--shadow-card`, `--shadow-dropdown`.
  - Accent & CTAs: `--color-accent-*` (`#3392ff` blue-400 ramp) powering `bg-button-primary` and `bg-button-danger` gradient utilities.
  - Status chips & severity: `--color-status-lime-*`, `--color-status-yellow-*`, `--color-status-rose-*`, `--color-status-orange-*`, `--color-status-blue-*`, `--color-status-purple-*`, `--color-status-cyan-*`.
- **Theme Persistence** (`frontend/src/lib/theme.ts`):
  - Persists user choice under `localStorage.getItem("veritas.theme")` (`"system"` default | `"light"` | `"dark"`).
  - Pre-hydration script in `frontend/index.html` resolves `"system"` against `prefers-color-scheme: dark` and applies `.dark`, `data-theme`, `data-theme-preference`, and `color-scheme` before first paint.
  - `ThemeToggle` switches seamlessly between System, Light, and Dark (cards on `/user/settings` & `/admin/settings`; compact switcher on Auth, Shared Reports, and Admin sidebar footer) using `document.startViewTransition` circular reveal when supported.

## Brand Assets

| Asset | Path | Use |
|------|------|-----|
| V mark | `/brand/veritas-mark.png` | Floating sidebar header & favicon (`BrandMark`), paired with `dark:bg-white dark:p-0.5` for contrast in dark sidebars |
| Stacked lockup | `/brand/veritas-lockup.png` | Auth showcase & public report header (`BrandLockup`) — placed on a white light pill (`bg-white`) so dark charcoal lettering stays legible in dark mode |
| App icon | `/brand/veritas-app-icon.png` | Square mark |
| Splash | `/brand/veritas-splash.png` | Brand showcase original |

## Conventions

1. All `/user/*` and `/admin/*` views use full fluid container widths (`w-full`, edge gutters `px-4 sm:px-6 lg:px-7`) paired with `BuiPageHeader` so content spans widescreen displays smoothly without dead side margins. Admin multi-view pages use horizontal `.admin-tabs-bar` / `.admin-tab-pill` controls rather than secondary nested sidebars, and `UserShell`/`AdminShell` own the sticky `< lg` mobile menu header to avoid duplicate triggers.
2. Dashboards compose crisp hairline-bordered `BuiStatRow`, `BuiFunnelCard`, `BuiHalfGaugeCard`, `BuiTabbedProgressCard`, `BuiChartCard` (ApexCharts reactive to `useThemeMode()`, adapting cleanly to bar charts for single-run scopes and inset summary `tiles`), and `BuiTableCard` / `.bui-table`.
3. Search inputs inside tables and toolbars use pill styling (`BuiSearchPill`).
4. Scan findings visualizations (`FindingsToolbar`, `RiskMatrixCard`, `Phase6AFindingBadges`, `ScanSbomTab`, `ScanReportModal`) rely exclusively on BoardUI CSS variables so contrast holds in both light and dark modes.
5. CSS cascade order in `frontend/src/main.tsx` imports `./styles/boardui-globals.css` before `./styles.css`; legacy rules in `styles.css` sit inside `@layer components` and base resets inside `@layer base`.
6. Update this file whenever design tokens, navigation structure, or brand assets change.
