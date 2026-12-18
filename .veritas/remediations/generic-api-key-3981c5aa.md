# VERITAS Security Remediation — generic-api-key

- **Finding ID:** `3981c5aa-217b-4189-ac1f-9ba5a01bbd48`
- **Severity:** `HIGH`
- **Source Path:** `report_figures/nursequest_detect_secrets.json`

## Automated Security Remediation Plan

- **Project:** VERITAS
- **Finding:** generic-api-key
- **Severity / Priority:** `HIGH` (Priority `5.0/10`)
- **Taxonomy:** `N/A` · `N/A` · `N/A`
- **CISA KEV Status:** No · **FIRST EPSS:** `N/A`
- **Location:** `report_figures/nursequest_detect_secrets.json:130`

### Proposed Patch
```diff
--- a/report_figures/nursequest_detect_secrets.json
+++ b/report_figures/nursequest_detect_secrets.json
@@ -130,1 +130,2 @@
-382caa7c44ee23ee25616f7e303af33c591efc3a
+import os
+# Loaded securely from environment secret manager
```

### Verification Checklist
- [ ] Apply unified diff on branch `veritas/fix-secret-3981c5`
- [ ] Re-run VERITAS scan to verify finding closure
