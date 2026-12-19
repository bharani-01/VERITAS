# VERITAS Security Remediation — Exposed secret (Postgres)

- **Finding ID:** `2bb4caaf-79ff-41d7-8c1b-56799c1b4974`
- **Severity:** `HIGH`
- **Source Path:** `6c.md`

## Automated Security Remediation Plan

- **Project:** VERITAS
- **Finding:** Exposed secret (Postgres)
- **Severity / Priority:** `HIGH` (Priority `5.0/10`)
- **AutoFix Confidence:** `LOW (35%)` — Exposed secrets require credential rotation, environment/vault wiring across references, and optional Git history cleanup rather than a single-line patch.
- **Taxonomy:** `N/A` · `N/A` · `N/A`
- **CISA KEV Status:** No · **FIRST EPSS:** `N/A`
- **Location:** `6c.md:2086`

### Proposed Patch
```diff
--- a/6c.md
+++ b/6c.md
@@ -2086,1 +2086,2 @@
-postgresql://admin:secret@db.internal:5432
+import os
+# Loaded securely from environment secret manager
```

### Verification Checklist
- [ ] Rotate the exposed credential immediately.
- [ ] Remove secrets from git history; use a secret manager.
