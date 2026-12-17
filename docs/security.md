# Security

## Password and tokens

- Passwords hashed with Argon2 (`argon2-cffi`)
- Session and one-time tokens stored as SHA-256 hashes only
- Reset / verify tokens expire (~30 minutes) and are single-use
- Password reset revokes all active sessions for that user

## Sessions

- Cookie name: `veritas_session`
- Flags: `HttpOnly`, `SameSite=Lax`, `Secure` when `SESSION_COOKIE_SECURE=true` or production
- TTL from `SESSION_TTL_HOURS` (default 24)

## Authorization

- Active status required for any authenticated API
- Admin routes require `role == admin`
- Workspace routes (`/workspace/*`) require the authenticated user to own the project/scan
- GitHub repo attach: server re-fetches the repo and requires `owner` to match the connected GitHub account
- Cannot demote or deactivate the last active administrator
- Admins cannot change their own role

## Account lifecycle status

`pending_verification` → `pending_approval` → `active` | `rejected` | `deactivated`

Login is blocked unless status is `active`.

## Audit log

- Server-side `audit_events` + unified `entity_state_history` ledger; database triggers forbid `UPDATE` and `DELETE` on all immutable audit/ledger tables (`SELECT, INSERT` only for `veritas_app` on PG 18); `entity_state_history` links transitions via SHA-256 hash chaining (`GET /admin/state-history/verify-chain`).
- Written after security-relevant actions: auth (login success/fail/block, logout, signup, verify, reset), **admin lifecycle** (approve/reject/deactivate/profile), workspace (project CRUD, scan start, GitHub connect/disconnect/failures, foreign-repo reject)
- Each event stores a rich `context_json` answering who / what / when / where / how (including HTTP `status_code` such as 200 / 401 / 429)
- API derives a display `severity` (`info`–`critical`) from action + status for the admin Audit UI
- Where: IP + multi-provider geolocation consensus (`ip-api`, `ipwho.is`, `ipapi.co`), cached per process; private/localhost IPs skipped
- Rate-limit blocks (`429`) are audited as `rate_limited`
- Does **not** log every HTTP request or every SQL query into `audit_events` (noise, PII risk, performance)
- Admin UI: `/admin/audit` via `GET /admin/audit-events` (filters including severity, infinite scroll, response code column) plus state-history verification/export via `GET /admin/state-history*`
- Admin Files: `/admin/files` browses real mounted disks (`GET /admin/fs/mounts`, `/admin/fs/list`) and downloads files (`GET /admin/fs/download`); path-safe under selected mount; blocks `/proc` `/sys` `/dev` `/run` and high-risk secrets (`.env`, private keys, `/etc/shadow`); list/download audited as `fs_list` / `fs_download`

## HTTP telemetry (Security dashboard)

- Separate `http_request_events` table for **metadata-only** live collection of application API routes (`/auth`, `/admin`, `/workspace`, `/webhooks`, `/health`)
- Middleware classifies path/query/header heuristics for SQLi, XSS, command injection, path traversal, SSRF, SSTI, open redirect, header abuse, CSRF, scanner UA, auth anomalies, and weak response headers; never stores bodies, cookies, passwords, or tokens (query secret params redacted)
- Admin APIs: `GET /admin/http-requests`, `GET /admin/security-overview` (Safe / Warning / Critical + volume buckets)
- `POST /admin/security-analyze` — AI agent (Groq) reviews recent HTTP classifications and returns countermeasure suggestions (fail-open if no key)
- Admin UI: `/admin/security` with ApexCharts live graphs + AI agent panel; retention capped (~7 days / 50k rows)
- Detection only — does not block requests (not a WAF)

## Rate limiting

In-memory limiter on signup, login, verify, reset, and profile update endpoints. Exceeded limits return `429` and write an audit event. Suitable for single-process local/dev; replace with shared store before multi-instance production scale-out.

## Secrets

- Never commit `backend/.env`
- Bootstrap admin credentials required for empty production DB
- Resend API key optional locally (emails stay `queued`)
- Ops alert mailbox via `OPS_ALERT_EMAIL` (missing scan engines / app-side scan failures); not a credential
- GitHub OAuth client secret and access tokens never returned to the client; tokens encrypted at rest (`TOKEN_ENCRYPTION_SECRET`)
- Optional `GROQ_API_KEY` for Rules+AI final report, remediations, and admin HTTP security analysis; scans fail-open (engines still complete) when unset or provider errors
- Never commit API keys; rotate any key pasted in chat before production
- Scan create quotas: `SCAN_RATE_LIMIT` / `SCAN_CONCURRENT_LIMIT` (429 when exceeded)
- Finding status/suppress and compare APIs enforce project ownership via scan→project
- `fail_severity` policy is evaluated server-side after engines merge
- GitHub API **401** (or decrypt failure) marks connection `needs_reauth`; **403** rate limits do not
- Push webhooks at `/webhooks/github` require valid `X-Hub-Signature-256` per project secret
- Repo clones for scans use short-lived workdirs under `VERITAS_SCAN_ROOT` (default `/tmp/veritas-scans`) and are deleted after the job. Prefer a large mounted EBS volume (e.g. `/data/veritas-scans`) in production.

## Agent rules

- Do not weaken cookie flags, hashing, or approval gates for convenience
- Do not log plaintext passwords or raw tokens
- Prefer fail-closed auth errors with generic client messages where enumeration matters (signup/reset already use opaque success messages)
