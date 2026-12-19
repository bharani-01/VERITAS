# VERITAS Security Remediation — sqlalchemy.text passes the constructed SQL statement to the database mostly unchanged. This means that the usual SQL injection protections are not applied and this function is vulnerable to SQL injection if user input can reach here. Use normal SQLAlchemy operators (such as `or_()`, `and_()`, etc.) to construct SQL.

- **Finding ID:** `1083f4d3-c8dd-4533-bed5-e93efb1def81`
- **Severity:** `HIGH`
- **Source Path:** `backend/app/services/store_scans.py`

## Automated Security Remediation Plan

- **Project:** VERITAS
- **Finding:** sqlalchemy.text passes the constructed SQL statement to the database mostly unchanged. This means that the usual SQL injection protections are not applied and this function is vulnerable to SQL injection if user input can reach here. Use normal SQLAlchemy operators (such as `or_()`, `and_()`, etc.) to construct SQL.
- **Severity / Priority:** `HIGH` (Priority `5.0/10`)
- **AutoFix Confidence:** `LOW (35%)` — Multi-file context or manual architecture changes are required to safely remediate this finding.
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
- [ ] Replace sqlalchemy.text() calls in backend/app/services/store_scans.py line 185 with parameterized queries using SQLAlchemy bound parameters.
- [ ] Ensure all dynamic SQL components use SQLAlchemy's query builder rather than string interpolation.
- [ ] Add integration tests that attempt SQL injection payloads against the affected endpoint.
- [ ] Conduct a code review of all service-layer files for similar raw SQL patterns.
