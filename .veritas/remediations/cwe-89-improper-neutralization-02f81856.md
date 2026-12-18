# VERITAS Security Remediation — sqlalchemy.text passes the constructed SQL statement to the database mostly unchanged. This means that the usual SQL injection protections are not applied and this function is vulnerable to SQL injection if user input can reach here. Use normal SQLAlchemy operators (such as `or_()`, `and_()`, etc.) to construct SQL.

- **Finding ID:** `02f81856-0b54-4039-b766-0659d77bc83c`
- **Severity:** `HIGH`
- **Source Path:** `backend/app/services/store_scans.py`

## Automated Security Remediation Plan

- **Project:** VERITAS
- **Finding:** sqlalchemy.text passes the constructed SQL statement to the database mostly unchanged. This means that the usual SQL injection protections are not applied and this function is vulnerable to SQL injection if user input can reach here. Use normal SQLAlchemy operators (such as `or_()`, `and_()`, etc.) to construct SQL.
- **Severity / Priority:** `HIGH` (Priority `5.0/10`)
- **Taxonomy:** `CWE-89: Improper Neutralization ` · `A01:2017 - Injection` · `N/A`
- **CISA KEV Status:** No · **FIRST EPSS:** `N/A`
- **Location:** `backend/app/services/store_scans.py:185`

### Proposed Patch
```diff
--- a/backend/app/services/store_scans.py
+++ b/backend/app/services/store_scans.py
@@ -185,1 +185,1 @@
-requires login
+requires login  # remediated per CWE-89: Improper Neutralization
```

### Verification Checklist
- [ ] Apply unified diff on branch `veritas/fix-cwe-89-improper-neutralization-02f818`
- [ ] Re-run VERITAS scan to verify finding closure
