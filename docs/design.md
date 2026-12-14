# Design system

## Direction

**BoardUI Marketing Dashboard aesthetic (Light + Dark mode)** — built on Tailwind v4 CSS tokens (`boardui-theme.css`, `boardui-typography.css`, `boardui-globals.css`), floating rounded-3xl collapsible sidebars, clean `#ffffff` / `#121212` app canvases, subtle `#f7f7f7` / `#171717` metric and analytics cards, inset white/dark summary sub-tiles, gradient blue primary buttons, semantic delta/severity chips, bordered `rounded-2xl` data tables, and View Transition circular Light/Dark switching.

## Surfaces & Navigation Boundaries

| Area | Path | Ownership |
|------|------|-----------|
| Auth & Shared Reports | `/`, `/signup`, `/forgot`, `/reset`, `/verify`, `/report/:token` | `frontend/src/components/AuthShell.tsx`, `frontend/src/pages/` |
| Admin | `/admin/`, `/admin/directory`, `/admin/directory/:userId`, `/admin/files`, `/admin/audit`, `/admin/security`, `/admin/profile`, `/admin/settings` | `frontend/src/admin/` (`AdminShell.tsx`, `AdminNav.tsx`) |
| User | `/user/`, `/user/projects`, `/user/projects/new`, `/user/projects/:projectId`, `/user/projects/:projectId/scans/:scanId`, `/user/profile`, `/user/settings` | `frontend/src/user/` (`UserShell.tsx`, `UserNav.tsx`) |

- Admin (`/admin/`) and User (`/user/`) maintain separate navigation components (`AdminNav` and `UserNav`) and separate shell layouts (`AdminShell` and `UserShell`).
- Shared UI building blocks live in `frontend/src/components/` and `frontend/src/components/boardui/` (`Button.tsx`, `Chip.tsx`, `MarketingWidgets.tsx`, `ThemeToggle.tsx`), along with shared `lib/` helpers.

## Tokens & Stylesheets

- **Typography**: Self-hosted `Inter Variable` (`--font-sans`) with optical Figma composite classes (`text-title-1-medium`, `text-title-2-medium`, `text-display-4-medium`, `text-body-medium`, `text-caption-1-medium`, etc.) and monospace system stack (`--font-mono`) for commits, fingerprints, IPs, and rule IDs.
- **BoardUI Semantic Tokens** (`frontend/src/styles/boardui-theme.css`):
  - Canvas & surfaces: `--color-background-canvas`, `--color-background-primary-default`, `--color-background-secondary-default`, `--color-background-inner-default`, `--color-stat-card-icon-background`.
  - Borders & elevation: `--color-border-table`, `--color-border-button-default`, `--color-separator-border`, `--shadow-sidebar`, `--shadow-nav-selected`, `--shadow-card`, `--shadow-dropdown`.
  - Accent & CTAs: `--color-accent-*` (`#3392ff` blue-400 ramp) powering `bg-button-primary` and `bg-button-danger` gradient utilities.
  - Status chips & severity: `--color-status-lime-*`, `--color-status-yellow-*`, `--color-status-rose-*`, `--color-status-orange-*`, `--color-status-blue-*`, `--color-status-purple-*`, `--color-status-cyan-*`.
- **Theme Persistence** (`frontend/src/lib/theme.ts`):
  - Persists user choice under `localStorage.getItem("veritas.theme")` (`"light"` | `"dark"`).
  - Pre-hydration script in `frontend/index.html` applies `.dark`, `data-theme`, and `color-scheme` before first paint.
  - `ThemeToggle` switches themes smoothly using `document.startViewTransition` circular reveal when supported.

## Brand Assets

| Asset | Path | Use |
|------|------|-----|
| V mark | `/brand/veritas-mark.png` | Floating sidebar header & favicon (`BrandMark`) |
| Stacked lockup | `/brand/veritas-lockup.png` | Auth showcase & public report header (`BrandLockup`) — placed on a white light pill (`bg-white`) so dark charcoal lettering stays legible in dark mode |
| App icon | `/brand/veritas-app-icon.png` | Square mark |
| Splash | `/brand/veritas-splash.png` | Brand showcase original |

## Conventions

1. All `/user/*` and `/admin/*` views use `BuiPageHeader` with breadcrumbs, title, contextual actions, and the mobile navigation drawer trigger (`onOpenMobileNav`).
2. Dashboards compose `BuiStatRow`, `BuiFunnelCard`, `BuiHalfGaugeCard`, `BuiTabbedProgressCard`, `BuiChartCard` (ApexCharts reactive to `useThemeMode()`), and `BuiTableCard` / `.bui-table`.
3. Search inputs inside tables and toolbars use pill styling (`BuiSearchPill`).
4. Scan findings visualizations (`FindingsToolbar`, `RiskMatrixCard`, `Phase6AFindingBadges`, `ScanSbomTab`, `ScanReportModal`) rely exclusively on BoardUI CSS variables so contrast holds in both light and dark modes.
5. CSS cascade order in `frontend/src/main.tsx` imports `./styles/boardui-globals.css` before `./styles.css`; legacy rules in `styles.css` sit inside `@layer components` and base resets inside `@layer base`.
6. Update this file whenever design tokens, navigation structure, or brand assets change.
