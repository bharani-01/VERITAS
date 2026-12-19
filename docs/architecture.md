# Architecture

## Repository layout

```text
VERITAS-Infosec/
├── AGENTS.md
├── README.md
├── .cursor/rules/
├── docs/
├── frontend/                      # React (Vite) source — single-server UI
│   └── src/
│       ├── admin/                 # Admin shell, nav, dashboard, directory, notifications, security
│       ├── user/                  # User shell, top-right NotificationBell, projects, BranchSwitcher, notifications, invites
│       ├── pages/                 # Public auth screens
│       ├── components/            # Auth-only UI (AuthShell)
│       └── lib/                   # api client, avatars, workspace types
└── backend/
    ├── requirements.txt
    ├── pytest.ini
    ├── tests/
    └── app/
        ├── main.py
        ├── core/ models/ db/ schemas/ services/ api/
        ├── alembic/               # Schema migrations (Alembic)
        └── web/
            ├── routes.py          # SPA + legacy HTML fallback
            └── static/
                ├── spa/           # npm run build output (served in prod)
                ├── auth/          # legacy fallback HTML
                ├── admin/
                └── user/
```

## Single-server request flow

1. Browser hits FastAPI on one origin (e.g. `:8000`).
2. Page routes (`/`, `/admin/`, `/admin/directory`, `/admin/audit`, `/admin/security`, `/user/projects`, …) return the React `index.html`.
3. JS/CSS load from `/assets/*` (Vite build hashed files).
4. React calls `/auth/*`, `/admin/*`, and `/workspace/*` JSON APIs with same-origin cookies.
   - New project Advanced loads branches via `GET /workspace/github/repos/{repo_id}/refs` (ownership re-checked server-side before listing refs).
5. Services persist via SQLAlchemy.

**Path rule:** never use the same path for SPA HTML and JSON. Example: users UI is `/admin/directory`; users API remains `/admin/users`.

No separate frontend host is required in production.

## Email

Transactional HTML lives in `backend/app/services/email_templates.py` (shared layout + builders). Copy is short and plain: product mark, one headline, one or two sentences, optional CTA, no gradients/emojis/marketing filler. Delivered via Resend (`email.py`); without an API key, deliveries stay `queued`.

### Database Schema (VERITAS v2 Normalized Append-Only Ledger)

VERITAS uses a **1NF–BCNF normalized, Google-style immutable append-only database architecture** (PostgreSQL 18 in production, full schema/trigger parity on SQLite for tests) with zero `UPDATE`/`DELETE` mutations on core domain entities:

- **Hub anchors**: `users_hub`, `projects_hub`, `project_memberships`, `scans_hub`, `finding_occurrences`, `notifications_hub`, `email_deliveries`
- **Append-only versioned history**: `user_identity_versions`, `user_credential_versions`, `user_governance_history`, `user_login_events`, `github_connection_versions`, `project_config_versions`, `project_repo_link_versions`, `project_membership_history`, `scan_commit_contexts`, `scan_share_versions`, `scan_state_history`, `finding_workflow_history`, `finding_ai_triages`, `finding_remediation_prs`, `suppression_decisions`, `scan_sbom_versions`, `notification_status_history`, `email_delivery_status_events`, `blocked_ip_events`, `system_setting_versions`, `cve_intel_versions`, `audit_events` (soft deletes via `is_tombstone` / `is_removed`)
- **1NF/BCNF child tables & content-addressable blobs**: `user_notification_rules`, `project_scan_engines`, `project_path_excludes`, `project_monitored_branches`, `scan_engine_selections`, `scan_path_exclude_snapshots`, `scan_severity_counts`, `vuln_rules_catalog`, `finding_engine_detections`, `finding_countermeasures`, `scan_sbom_license_counts`, `raw_payload_blobs` (SHA-256 deduplicated)
- **Mutable operational caches** (only tables permitting `UPDATE`/`DELETE`): `auth_sessions`, `one_time_tokens`, `scan_live_progress`, `http_request_events`
- **Database-enforced immutability & views**: `BEFORE UPDATE OR DELETE` triggers (`veritas_block_mutation()` on PG 18, `RAISE(ABORT, ...)` on SQLite) reject mutations on all 42 immutable tables, paired with `v_*_current` views (`DISTINCT ON` on PG 18, `ROW_NUMBER()` on SQLite) and least-privilege PG role `veritas_app` (`SELECT, INSERT` only on immutable tables).
- **Tamper-evident admin ledger**: `entity_state_history` records every state transition with SHA-256 `prev_hash -> record_hash` chaining (`GET /admin/state-history`, `GET /admin/state-history/export.csv`, `GET /admin/state-history/verify-chain`).

**Timestamps:** stored as UTC. API JSON always emits ISO-8601 with a `Z` suffix (`to_iso_utc`) so browsers do not mis-parse SQLite’s naive datetimes as local time. The SPA parses API times via `lib/time.ts` (`parseUtc`) and displays them in the user’s locale.

## Lifespan

On startup (`main.lifespan`):

1. `ensure_schema()` — applies v2 DDL (tables, views, triggers) on fresh SQLite/dev DBs or skips DDL when PostgreSQL v2 tables are already provisioned by Alembic (`veritas_migrator` owner vs least-privilege `veritas_app` runtime)
2. `bootstrap_admin()` — creates first admin from env when `users_hub` is empty

## Frontend build

```bash
cd frontend && npm run build
```

Output lands in `backend/app/web/static/spa` and is what uvicorn serves.

## Scan pipeline (Phase 4–6 quality pack)

1. Clone linked repo (short-lived workdir)
2. Selected engines run in parallel (soft-skip if missing): Gitleaks → TruffleHog → detect-secrets → OSV → pip-audit → Trivy → Checkov → Semgrep → Bandit → njsscan → Hadolint → ShellCheck → Zizmor → Actionlint → KubeLinter → TFLint (+ optional live DAST probe & SBOM)

3. Correlate/deduplicate + threat intel enrichment (KEV/EPSS) → optional streaming agentic AI summary (`services/ai_report.py` + `services/ai_tools.py` over `/workspace/ws` and `?stream=1` SSE; Groq primary, free tool-capable OpenRouter models fallback, fail-open)
4. Severity policy gate -> persist summary (`by_severity`, `ai_report`, engine meta)
5. On explicit Pull Request creation (`POST /workspace/findings/{finding_id}/fix-pr`), `remediation.py` + `github.py` (`resolve_bot_token`) verify/score patches in `_assess_remediation` (`code_fix` + High/Medium confidence vs. `guided_todo` + TODO checklist + copyable AI fix prompt), open PRs with `veritas-autofix[bot]` GitHub App installation tokens (`github_app_bot` for Verified `web-flow` commits and `[bot]` PR authorship, matching Aikido AutoFix) with owner OAuth + `370767269+veritas-autofix[bot]@users.noreply.github.com` author fallback, drive the in-app **Install & Verify** prompt via `GET /workspace/github/bot-status` (`GitHubBotInstallPrompt`), and sync `pull_request` merge/close state on `/webhooks/github`
