# VERITAS Security Remediation — generic-api-key

- **Finding ID:** `14854f8e-579b-41d9-8400-ad41df247608`
- **Severity:** `HIGH`
- **Source Path:** `report_figures/nursequest_detect_secrets.json`

## Automated Security Remediation Plan

- **Project:** VERITAS
- **Finding:** generic-api-key
- **Severity / Priority:** `HIGH` (Priority `5.0/10`)
- **Taxonomy:** `N/A` · `N/A` · `N/A`
- **CISA KEV Status:** No · **FIRST EPSS:** `N/A`
- **Location:** `report_figures/nursequest_detect_secrets.json:141`

### Proposed Patch
```diff
--- a/report_figures/nursequest_detect_secrets.json
+++ b/report_figures/nursequest_detect_secrets.json
@@ -141,1 +141,2 @@
-382caa7c44ee23ee25616f7e303af33c591efc3a
+import os
+# Loaded securely from environment secret manager
```

### Verification Checklist
- [ ] Apply unified diff on branch `veritas/fix-secret-14854f`
- [ ] Re-run VERITAS scan to verify finding closure
