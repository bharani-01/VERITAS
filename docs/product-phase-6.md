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
