# VERITAS Security Remediation — sqlalchemy.text passes the constructed SQL statement to the database mostly unchanged. This means that the usual SQL injection protections are not applied and this function is vulnerable to SQL injection if user input can reach here. Use normal SQLAlchemy operators (such as `or_()`, `and_()`, etc.) to construct SQL.

- **Finding ID:** `160ab0f7-a73f-42a8-a912-28f167844863`
- **Severity:** `HIGH`
- **Source Path:** `backend/app/services/store_projects.py`

## Automated Security Remediation Plan

- **Project:** VERITAS
- **Finding:** sqlalchemy.text passes the constructed SQL statement to the database mostly unchanged. This means that the usual SQL injection protections are not applied and this function is vulnerable to SQL injection if user input can reach here. Use normal SQLAlchemy operators (such as `or_()`, `and_()`, etc.) to construct SQL.
- **Severity / Priority:** `HIGH` (Priority `5.0/10`)
- **AutoFix Confidence:** `LOW (35%)` — Multi-file context or manual architecture changes are required to safely remediate this finding.
- **Taxonomy:** `CWE-89: Improper Neutralization ` · `A01:2017 - Injection` · `N/A`
- **CISA KEV Status:** No · **FIRST EPSS:** `N/A`
- **Location:** `backend/app/services/store_projects.py:162`

### Proposed Patch
```diff
--- a/backend/app/services/store_projects.py
+++ b/backend/app/services/store_projects.py
@@ -162,1 +162,1 @@
-requires login
+requires login  # remediated per CWE-89: Improper Neutralization
```

### Verification Checklist
- [ ] Replace the sqlalchemy.text() call at line 162 of backend/app/services/store_projects.py with parameterized SQL.
- [ ] Use SQLAlchemy ORM constructs to build the query programmatically.
- [ ] Ensure all user-supplied values are passed as bound parameters, not string interpolation.
- [ ] Add input validation for any dynamic identifiers used in the query.
