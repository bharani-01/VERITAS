# Product — VERITAS Phase 6 (Enterprise Intelligence & Active Defense)

## Purpose

Deliver end-to-end multi-engine vulnerability correlation, real-time threat intelligence enrichment, compliance governance, live dynamic application security testing (DAST), automated pull request remediations, and active intrusion prevention system (IPS) quarantine.

---

## Phase 6A: Enterprise Intelligence & Correlation

- **Cross-Engine Vulnerability Correlation**: Deduplication and fingerprinting across SAST, Secrets, SCA, and Trivy SBOM.
- **Threat Intelligence Feeds**: CISA KEV (Known Exploited Vulnerabilities) and FIRST EPSS (Exploit Prediction Scoring System) live cache and enrichment.
- **CycloneDX SBOM Generation**: Automated software bill of materials extraction with copyleft license policy checks (GPL, AGPL, LGPL).

---

## Phase 6B: Enterprise Governance & Compliance

- **Project RBAC**: 4 granular project-level roles (`admin`, `lead`, `developer`, `auditor`).
- **Two-Person Suppression Governance**: Optional project setting requiring lead approval for finding suppressions, with automatic SLA-based expiration and reopening.
- **Compliance Posture Reports**: Framework mapping for OWASP Top 10 (2021), SOC 2 Type II, and ISO/IEC 27001 with exportable verification certificates.

---

## Phase 6C: Live DAST, Active IPS & Remediation Engine

### 1. Live Web App DAST Probe Engine (`dast_probe.py`)
- Target URL validation with anti-SSRF protections against private, loopback, link-local, multicast, and cloud metadata ranges (AWS `169.254.169.254`, GCP metadata).
- Target TLS/SSL certificate health and validity inspection.
- Security headers audit: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`.
- Cookie security audit: `Secure`, `HttpOnly`, and `SameSite` compliance.
- CORS misconfiguration probe: Reflection of arbitrary `Origin: https://evil-attacker.example` with `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true`.
- Sensitive file exposure probes: Signature-verified checks for `/.env`, `/.git/HEAD`, `/.git/config`, `/openapi.json`, `/swagger.json`.

### 2. Automated Fix PR / Remediation Generator (`remediation.py`)
- Deterministic manifest/diff generation (`requirements*.txt`, `package.json`, secrets, SQLi, XSS, security headers) grounded in repository file context when available.
- Optional Groq LLM (with OpenRouter fallback) diff refinement grounded in the target source window, with fail-open fallback to deterministic templates.
- Unified diff preview endpoint: `POST /workspace/findings/{finding_id}/fix-plan`.
- Live GitHub Pull Request creation endpoint: `POST /workspace/findings/{finding_id}/fix-pr` (RBAC write-checked via GitHub OAuth `repo` scope): creates branch `veritas/fix-...`, applies the source patch directly (or creates `.veritas/remediations/<slug>.md` when a target line patch cannot be matched), commits via GitHub Contents API, opens the PR (`POST /repos/{owner}/{repo}/pulls`), and persists `remediation_pr_url`, `remediation_pr_number`, `remediation_branch`, and `remediation_pr_state` on the finding.

### 3. Active IPS Auto-Quarantine & Pre-Routing Block
- Automated IPS quarantine: When an IP triggers $\ge 5$ attack signals within 60 seconds, it is quarantined for 60 minutes in `blocked_ips` and in-memory TTL cache.
- Pre-routing ASGI middleware enforcement: Returns HTTP 403 Forbidden with `{"detail": "IP address temporarily quarantined by VERITAS Active IPS"}`.
- Admin management endpoints:
  - `GET /admin/security/blocked-ips`: List all quarantined and expired IPs.
  - `POST /admin/security/blocked-ips`: Manually quarantine an IP address.
  - `DELETE /admin/security/blocked-ips/{ip_address}`: 1-click unblock and eviction from active cache.

### 4. Interactive 5x5 Risk Matrix & UI Controls
- `RiskMatrixCard.tsx`: Interactive $5 \times 5$ Likelihood $\times$ Impact risk heatmap with severity counts and 1-click cell filtering.
- `ScanReportModal.tsx`: Visual matrix filter state and unified diff / PR fix plan modal display.
- `UserProjectDetailPage.tsx`: DAST live base URL configuration, two-person suppression checkbox, SLA day counters, and team access governance.
- `AdminSecurityPage.tsx`: Live Quarantined IPs (Active IPS) card with manual block and 1-click unblock.

---

## Phase 6D: Multi-Branch Scanning, Team Invitations & Notification Studio

### 1. Multi-Branch Repository Switching & Batch Scanning
- **Branch Context Switcher**: `BranchSwitcher.tsx` renders directly beside `ProjectSwitcher` in `UserProjectDetailPage`, synced with `?branch=`, showing watched status, default branch, scan status dots, and per-branch finding totals (`GET /workspace/projects/{id}/branches`).
- **Batch Multi-Branch Scans & Watch List**: `POST /workspace/projects/{id}/scans` accepts `refs: list[str]` to scan single or multiple branches simultaneously; `GET /workspace/projects/{id}/scans?branch=` filters scans per ref; `monitored_branches` (`projects.monitored_branches_json`) drives multi-branch webhook push triggers.

### 2. GitHub-Style Team Collaboration & Invite Workflow
- **Active Account Directory Search**: `GET /workspace/users/search?q=` matches active accounts by `@username` or display name while masking emails (`email_hint`) and reporting existing member role/invite status.
- **Accept/Decline Invites, Email Delivery & Live Status**: Owners invite members with `require_acceptance=true` (`project_members.invite_status` = `pending` → `accepted` / `declined`), triggering real-time `team_invite` notifications, transactional `project_invite` emails (on initial invite and resend), and WebSocket `project_members_updated` broadcasts.
- **Dedicated Invite Acceptance View**: `/user/invites/:projectId` (`UserInvitePage.tsx`) displays project metadata, inviter profile, assigned role scope, and Confirm/Deny actions (`POST /workspace/projects/{id}/members/respond`), alongside role edits (`PATCH /workspace/projects/{id}/members/{member_user_id}`).
- **Strict RBAC & Shared-Repo Credentials**: Collaborator access (`project_members`) applies across dashboard metrics, project list, scan triggers, branch listings, PR creation, and UI controls (`auditor` read-only vs `developer` / `security_lead` / `owner`), using `resolve_repo_owner_user` so collaborators scan and branch-check the owner's linked GitHub repo seamlessly.
- **Anti-Misuse Scan & Governance Safeguards**: Developer scanning is disabled by default (`allow_developer_scans=false`, owner-configurable), governance/DAST URL/repo changes are restricted to project owners, git refs and action URLs are validated against CLI injection and open redirects, linked-project scan targets cannot be overridden, and synchronous preflight checks validate owner GitHub auth, per-project concurrency/rate limits, and duplicate active branch scans before queueing.

### 3. Notification Center, Top-Right Hover Bell & Admin Broadcasts
- **Top-Right Hover Bell**: `NotificationBell.tsx` mounts fixed top-right on `/user/*` (removed from `UserNav` sidebar) with unread badge, live WebSocket updates (`notification_created`, `notifications_unread_count`), hover preview popover (`limit=8`), and smart click routing (`/user/notifications` or `/user/invites/:projectId`).
- **User Notifications & Scan Rules**: `/user/notifications` (`UserNotificationsPage.tsx`) provides category filtering (`alert`, `update`, `message`, `promotion`, `scan`, `team_invite`), search, single/bulk read & dismiss (`/workspace/notifications*`), and `"Notify on scan"` rule toggles synced with `/user/settings` (`PUT /workspace/notification-preferences`).
- **Admin Notification Studio**: `/admin/notifications` (`AdminNotificationsPage.tsx`) enables administrators to compose and target Updates, Promotions, Alerts, or Direct Messages to All Active Users or Selected Users (`POST /admin/notifications`, `GET /admin/notifications/history`), respecting per-user opt-out preferences and optional email delivery.

---

## Phase 6E: Normalized Immutable Append-Only Ledger & PostgreSQL 18 Cutover

- **1NF–BCNF Normalized Architecture**: Eliminated multi-valued JSON preference/engine/branch/license lists into dedicated 1NF tables, isolated rule taxonomy into `vuln_rules_catalog`, and deduplicated large JSON/text payloads in SHA-256 content-addressable `raw_payload_blobs`.
- **Append-Only State & Tombstones (Zero UPDATE / Zero DELETE)**: All core domain tables split into immutable hub anchors + append-only `*_versions`/`*_history` satellites (`is_tombstone` / `is_removed` soft deletes) enforced at the database layer via `BEFORE UPDATE OR DELETE` triggers (`trg_immutable_*` / `trg_no_upd_*` / `trg_no_del_*`), read through `v_*_current` views.
- **Cryptographic Admin State History Ledger**: Every identity, governance, membership, project, scan, finding, suppression, IPS block, and GitHub connection transition appends to `entity_state_history` with advisory-locked SHA-256 `prev_hash -> record_hash` chaining. Admin endpoints: `GET /admin/state-history`, `GET /admin/state-history/export.csv`, and `GET /admin/state-history/verify-chain`.
- **PostgreSQL 18 Production Cutover**: Runs on PG 18 backed by `/mnt/veritas200` with Alembic schema management (`veritas_migrator`) and least-privilege `veritas_app` runtime permissions (`SELECT, INSERT` only on immutable ledger tables).

---

## Phase 6F: `veritas-autofix[bot]` Pull Request Identity & Merge Sync

- **PR-Only Bot Identity (`POST /workspace/findings/{finding_id}/fix-pr`)**: Runs strictly when opening a Pull Request from a finding (matching Aikido AutoFix architecture, with no separate AutoFix UI page or automatic post-scan PR runs). `resolve_bot_token` uses:
  1. **GitHub App `[bot]`** (`GITHUB_APP_ID` + `GITHUB_APP_PRIVATE_KEY_PEM`/`_PATH`) when installed on the repository for native `veritas-autofix[bot]` PR authorship, Verified `web-flow` commits, `veritas-autofix` + `security` PR labels, and `veritas-autofix[bot]` Check Runs.
  2. **Owner OAuth Fallback** (`oauth_bot_identity`) with `veritas-autofix[bot] <370767269+veritas-autofix[bot]@users.noreply.github.com>` commit author attribution and a one-click install link (`install_url`) when the App is not yet installed on that repo.
- **GitHub Webhook PR Lifecycle Sync**: `/webhooks/github` tracks `pull_request` `closed`/`merged` events directly in append-only `autofix_job_events` and `finding_remediation_prs`.
- **In-App Install & Verify Prompt (`GET /workspace/github/bot-status`)**: Project creation (`UserNewProjectPage`), project detail (`UserProjectDetailPage`), and finding PR controls (`ScanReportModal`) surface `GitHubBotInstallPrompt` to check `/repos/{owner}/{repo}/installation` server-side, deep-link to `https://github.com/apps/veritas-autofix/installations/new`, and verify installation live (both on button click and window focus).
- **Aikido-Style Fix Classification, Confidence & AI Fix Prompts (`fix-plan` / `ScanReportModal`)**: Small localized patches (`_apply_sca_update` / `_apply_unified_diff` verified with dry-run + Python/JSON syntax validation) surface **High** or **Medium** confidence scores with 1-click code PRs, while complex/multi-file/secret/DAST findings classify as `guided_todo` with an interactive remediation TODO checklist and a 1-click **Copy AI Fix Prompt** for Cursor / Claude Code / Copilot.
