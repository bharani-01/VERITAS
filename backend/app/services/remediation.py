from __future__ import annotations

import ast
import json
import logging
import os
import re
from typing import Any

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import GROQ_API_KEY, GROQ_MODEL, OPENROUTER_FREE_MODELS, OPENROUTER_REPORT_MODEL, reload_env
from app.core.logging import log_action
from app.services import github as github_svc
from app.services.projects import get_owned_scan, public_finding
from app.services.store_scans import append_finding_remediation_pr, get_finding

logger = logging.getLogger(__name__)

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_LOCKFILE_TO_MANIFEST = {
    "package-lock.json": "package.json",
    "npm-shrinkwrap.json": "package.json",
    "yarn.lock": "package.json",
    "pnpm-lock.yaml": "package.json",
}


def _sanitize_branch_slug(val: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9\-]+", "-", val.strip().lower()).strip("-")
    return slug[:36] or "security-patch"


def _repo_relative_path(raw_path: str | None) -> str | None:
    text = (raw_path or "").strip().replace("\\", "/")
    if not text or text.startswith("http://") or text.startswith("https://"):
        return None
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    if not text or ".." in text.split("/"):
        return None
    return text


def _extract_sca_metadata(finding: Any) -> tuple[str | None, str | None, str | None]:
    raw_data: dict[str, Any] = {}
    if finding.raw_json:
        try:
            loaded = json.loads(finding.raw_json)
            if isinstance(loaded, dict):
                raw_data = loaded
        except Exception:
            raw_data = {}
    pkg = raw_data.get("package_name") or raw_data.get("PkgName") or raw_data.get("package")
    installed_ver = raw_data.get("installed_version") or raw_data.get("InstalledVersion") or raw_data.get("version")
    fixed_ver = (
        raw_data.get("fixed_version")
        or raw_data.get("FixedVersion")
        or (
            raw_data.get("fix_versions")[0]
            if isinstance(raw_data.get("fix_versions"), list) and raw_data.get("fix_versions")
            else None
        )
    )
    return (
        str(pkg) if pkg else None,
        str(installed_ver) if installed_ver else None,
        str(fixed_ver) if fixed_ver else None,
    )


def _build_deterministic_diff(finding: Any) -> tuple[str, bool]:
    """Return `(unified_diff, is_auto_applicable_template)`."""
    file_path = _repo_relative_path(finding.file_path) or "src/app.py"
    pkg, installed_ver, fixed_ver = _extract_sca_metadata(finding)

    if finding.vuln_family in ("sca", "dependency", "license") or pkg:
        pkg_name = str(pkg or "package")
        old_ver = str(installed_ver or "1.0.0")
        new_ver = str(fixed_ver or "latest-patched")
        base_name = file_path.rsplit("/", 1)[-1].lower()
        if base_name in _LOCKFILE_TO_MANIFEST:
            parent = file_path.rsplit("/", 1)[0] if "/" in file_path else ""
            manifest = _LOCKFILE_TO_MANIFEST[base_name]
            target_file = f"{parent}/{manifest}".lstrip("/") if parent else manifest
        else:
            target_file = file_path
        if target_file.endswith("package.json"):
            return (
                (
                    f"--- a/{target_file}\n"
                    f"+++ b/{target_file}\n"
                    f"@@ -1,3 +1,3 @@\n"
                    f'-    "{pkg_name}": "{old_ver}"\n'
                    f'+    "{pkg_name}": "^{new_ver}"\n'
                ),
                bool(pkg and fixed_ver),
            )
        return (
            (
                f"--- a/{target_file}\n"
                f"+++ b/{target_file}\n"
                f"@@ -1,1 +1,1 @@\n"
                f"-{pkg_name}=={old_ver}\n"
                f"+{pkg_name}>={new_ver}\n"
            ),
            bool(pkg and fixed_ver),
        )

    if finding.vuln_family in ("secret", "secrets"):
        line_no = finding.line_start or 1
        snippet = (finding.snippet or "API_KEY = 'REDACTED'").splitlines()[0]
        return (
            (
                f"--- a/{file_path}\n"
                f"+++ b/{file_path}\n"
                f"@@ -{line_no},1 +{line_no},2 @@\n"
                f"-{snippet}\n"
                f"+import os\n"
                f"+# Loaded securely from environment secret manager\n"
            ),
            False,
        )

    if finding.engine == "veritas_dast":
        return (
            (
                "--- a/backend/app/services/security_headers.py\n"
                "+++ b/backend/app/services/security_headers.py\n"
                "@@ -1,3 +1,8 @@\n"
                "+response.headers['Content-Security-Policy'] = \"default-src 'self'; frame-ancestors 'none'\"\n"
                "+response.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains; preload'\n"
                "+response.headers['X-Content-Type-Options'] = 'nosniff'\n"
                "+response.headers['X-Frame-Options'] = 'DENY'\n"
            ),
            False,
        )

    line_no = finding.line_start or 1
    old_line = (finding.snippet or "# vulnerable code").splitlines()[0]
    return (
        (
            f"--- a/{file_path}\n"
            f"+++ b/{file_path}\n"
            f"@@ -{line_no},1 +{line_no},1 @@\n"
            f"-{old_line}\n"
            f"+{old_line}  # remediated per {finding.cwe or finding.rule_id or 'VERITAS policy'}\n"
        ),
        False,
    )


def _apply_sca_update(original_text: str, *, target_file: str, pkg: str | None, fixed_ver: str | None) -> str | None:
    """Attempt an exact manifest version bump on package.json or requirements*.txt."""
    if not pkg or not fixed_ver or fixed_ver == "latest-patched":
        return None
    name_lower = target_file.rsplit("/", 1)[-1].lower()
    if name_lower == "package.json":
        pattern = re.compile(rf'("{re.escape(pkg)}"\s*:\s*")([^"]+)(")')
        new_text, count = pattern.subn(rf'\g<1>^{fixed_ver}\g<3>', original_text, count=1)
        if count and new_text != original_text:
            return new_text
        return None

    if "requirements" in name_lower and name_lower.endswith(".txt"):
        pattern = re.compile(
            rf"^(\s*{re.escape(pkg)}(?:\[[^\]]+\])?\s*)(?:===|==|~=|>=|<=|!=|<|>)?\s*([^\s;#]+)?(.*)$",
            re.IGNORECASE | re.MULTILINE,
        )

        def _replace(match: re.Match[str]) -> str:
            prefix, _old, suffix = match.group(1), match.group(2), match.group(3)
            return f"{prefix}>={fixed_ver}{suffix}"

        new_text, count = pattern.subn(_replace, original_text, count=1)
        if count and new_text != original_text:
            return new_text
    return None


def _apply_unified_diff(
    original_text: str,
    diff_text: str,
    *,
    hint_line: int | None = None,
) -> str | None:
    """Safely apply a unified diff to `original_text`; returns None if hunks don't match cleanly."""
    if not diff_text or "@@" not in diff_text:
        return None
    had_trailing_nl = original_text.endswith("\n")
    lines = original_text.splitlines()
    raw_hunks = diff_text.splitlines()

    hunks: list[tuple[int, list[str], list[str]]] = []
    idx = 0
    while idx < len(raw_hunks):
        line = raw_hunks[idx]
        m = _HUNK_RE.match(line)
        if not m:
            idx += 1
            continue
        start_line = max(int(m.group(1)) - 1, 0)
        idx += 1
        old_block: list[str] = []
        new_block: list[str] = []
        has_mutation = False
        while idx < len(raw_hunks):
            hl = raw_hunks[idx]
            if hl.startswith("@@") or hl.startswith("--- ") or hl.startswith("+++ ") or hl.startswith("diff --git "):
                break
            if hl.startswith("\\ No newline"):
                idx += 1
                continue
            if hl.startswith("-"):
                has_mutation = True
                old_block.append(hl[1:])
            elif hl.startswith("+"):
                has_mutation = True
                new_block.append(hl[1:])
            elif hl.startswith(" "):
                old_block.append(hl[1:])
                new_block.append(hl[1:])
            elif hl == "":
                old_block.append("")
                new_block.append("")
            else:
                break
            idx += 1
        if has_mutation and (old_block or new_block):
            hunks.append((start_line, old_block, new_block))

    if not hunks:
        return None

    updated = list(lines)
    cumulative_offset = 0
    for orig_start, old_block, new_block in hunks:
        if not old_block:
            insert_at = min(max(orig_start + cumulative_offset, 0), len(updated))
            updated[insert_at:insert_at] = new_block
            cumulative_offset += len(new_block)
            continue

        expected_at = min(max((hint_line - 1 if orig_start == 0 and hint_line else orig_start) + cumulative_offset, 0), len(updated))
        span = len(old_block)
        matched_pos: int | None = None
        candidates: list[int] = [expected_at]
        for delta in range(1, 50):
            if expected_at - delta >= 0:
                candidates.append(expected_at - delta)
            if expected_at + delta + span <= len(updated):
                candidates.append(expected_at + delta)
        for pos in candidates:
            if pos + span <= len(updated) and updated[pos : pos + span] == old_block:
                matched_pos = pos
                break
        if matched_pos is None:
            stripped_old = [x.rstrip() for x in old_block]
            for pos in candidates:
                if pos + span <= len(updated) and [x.rstrip() for x in updated[pos : pos + span]] == stripped_old:
                    matched_pos = pos
                    break
        if matched_pos is None:
            return None

        updated[matched_pos : matched_pos + span] = new_block
        cumulative_offset += len(new_block) - span

    result = "\n".join(updated)
    if had_trailing_nl and not result.endswith("\n"):
        result += "\n"
    if result == original_text:
        return None
    return result


def _llm_refine_diff(
    finding: Any,
    *,
    code_context: str | None,
) -> str | None:
    """Try Groq then OpenRouter to refine unified diff grounded in actual code context."""
    reload_env()
    providers: list[tuple[str, dict[str, str], str]] = []
    groq_key = (os.getenv("GROQ_API_KEY") or GROQ_API_KEY or "").strip()
    or_key = (os.getenv("OPENROUTER_API_KEY") or "").strip()
    if groq_key:
        providers.append(
            (
                "https://api.groq.com/openai/v1/chat/completions",
                {"Authorization": f"Bearer {groq_key}", "Content-Type": "application/json"},
                (os.getenv("GROQ_MODEL") or GROQ_MODEL or "openai/gpt-oss-120b").strip(),
            )
        )
    if or_key:
        public_url = (os.getenv("PUBLIC_APP_URL") or "https://veritas.trackifyapp.co.in").rstrip("/")
        providers.append(
            (
                "https://openrouter.ai/api/v1/chat/completions",
                {
                    "Authorization": f"Bearer {or_key}",
                    "Content-Type": "application/json",
                    "HTTP-Referer": public_url,
                    "X-Title": "VERITAS",
                },
                (os.getenv("OPENROUTER_REPORT_MODEL") or OPENROUTER_REPORT_MODEL or OPENROUTER_FREE_MODELS[0]).strip(),
            )
        )

    if not providers or os.getenv("APP_ENV") == "test" or not (code_context or finding.snippet):
        return None

    payload_obj = {
        "title": finding.title,
        "cwe": finding.cwe,
        "file_path": finding.file_path,
        "line": finding.line_start,
        "snippet": finding.snippet,
        "file_context_window": code_context,
        "message": finding.message,
    }
    for endpoint, headers, model in providers:
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    endpoint,
                    headers=headers,
                    json={
                        "model": model,
                        "temperature": 0.1,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {
                                "role": "system",
                                "content": (
                                    "Return JSON only: {\"unified_diff\": \"--- a/...\\n+++ b/...\\n@@ ...\"} "
                                    "with exact context lines matching file_context_window/snippet so git apply succeeds."
                                ),
                            },
                            {"role": "user", "content": json.dumps(payload_obj)},
                        ],
                    },
                )
                if resp.status_code == 200:
                    parsed = json.loads(resp.json()["choices"][0]["message"]["content"])
                    diff = parsed.get("unified_diff")
                    if isinstance(diff, str) and "--- " in diff and "@@" in diff:
                        return diff
        except Exception as exc:
            logger.debug("AI diff refinement failed for %s (fail-open): %s", model, str(exc)[:160])
    return None


def _context_window_from_file(content: str, line_start: int | None) -> str:
    lines = content.splitlines()
    if not lines:
        return ""
    center = max((line_start or 1) - 1, 0)
    lo = max(center - 20, 0)
    hi = min(center + 25, len(lines))
    return "\n".join(lines[lo:hi])


def _diff_change_counts(diff_text: str) -> int:
    count = 0
    for line in (diff_text or "").splitlines():
        if line.startswith("+++ ") or line.startswith("--- "):
            continue
        if line.startswith("+") or line.startswith("-"):
            count += 1
    return count


def _is_major_semver_bump(old_ver: str | None, new_ver: str | None) -> bool:
    if not old_ver or not new_ver or new_ver == "latest-patched":
        return False
    m_old = re.match(r"^[~^v=<> ]*(\d+)", str(old_ver).strip())
    m_new = re.match(r"^[~^v=<> ]*(\d+)", str(new_ver).strip())
    if not m_old or not m_new:
        return False
    return int(m_new.group(1)) > int(m_old.group(1))


def _check_patched_syntax(target_path: str | None, patched_text: str) -> bool:
    path_lower = (target_path or "").lower()
    if path_lower.endswith(".py"):
        try:
            ast.parse(patched_text)
        except SyntaxError:
            return False
    elif path_lower.endswith(".json"):
        try:
            json.loads(patched_text)
        except ValueError:
            return False
    return True


def _build_todo_checklist(finding: Any, *, target_path: str | None) -> list[str]:
    loc = target_path or finding.file_path or "affected component"
    if finding.line_start:
        loc = f"{loc}:{finding.line_start}"

    if getattr(finding, "countermeasures_json", None):
        try:
            cms = json.loads(finding.countermeasures_json)
            if isinstance(cms, list):
                extracted: list[str] = []
                for item in cms:
                    if isinstance(item, dict):
                        for step in item.get("steps") or []:
                            if isinstance(step, str) and step.strip():
                                extracted.append(step.strip())
                if extracted:
                    return extracted[:5]
        except Exception:
            pass

    pkg, installed_ver, fixed_ver = _extract_sca_metadata(finding)
    family = (finding.vuln_family or "").lower()

    if family in ("secret", "secrets"):
        return [
            "Revoke and rotate the exposed credential immediately in the issuing service dashboard.",
            f"Replace the literal credential in {loc} with a runtime secret/environment lookup.",
            "Audit repository callers and deployment configs to ensure no fallback copies remain.",
            "If the secret reached shared Git history, purge history (git filter-repo) and re-scan in VERITAS.",
        ]
    if finding.engine == "veritas_dast":
        return [
            f"Inspect the live HTTP exposure flagged at {finding.file_path or loc}.",
            "Enforce strict security headers, CORS origin allowlists, or route guards in server middleware / reverse proxy.",
            "Verify the response headers and access control against staging with a VERITAS DAST re-scan.",
        ]
    if family in ("sca", "dependency", "license") or pkg:
        pkg_label = pkg or "the vulnerable package"
        target_ver = fixed_ver or "a non-vulnerable release"
        old_label = f" (currently {installed_ver})" if installed_ver else ""
        return [
            f"Upgrade {pkg_label}{old_label} to {target_ver} in {loc}.",
            "Regenerate lockfiles so transitive dependency hashes stay consistent.",
            "Run your build and unit/integration test suite to verify API compatibility, then re-scan.",
        ]
    rule_ref = finding.cwe or finding.rule_id or finding.engine
    return [
        f"Trace untrusted inputs and callers reaching {loc} ({rule_ref}).",
        f"Refactor the vulnerable pattern ({finding.title}) using safe parameterized or allowlisted APIs across all affected call sites.",
        "Add or update a targeted regression test covering the security edge case.",
        "Run tests/linters and re-run VERITAS to confirm closure.",
    ]


def _build_ai_fix_prompt(
    finding: Any,
    *,
    project_name: str,
    target_path: str | None,
    code_ctx: str | None,
    unified_diff: str,
    todo_steps: list[str],
    remediation_kind: str,
) -> str:
    loc = target_path or finding.file_path or "repository target"
    if finding.line_start:
        end_part = f"-{finding.line_end}" if finding.line_end and finding.line_end != finding.line_start else ""
        loc = f"{loc}:{finding.line_start}{end_part}"
    taxonomy = " · ".join(
        x for x in (finding.cwe, finding.cve_id, finding.owasp_category, finding.rule_id) if x
    ) or finding.engine
    snippet_block = (code_ctx or finding.snippet or "").strip()
    steps_md = "\n".join(f"- {step}" for step in todo_steps)
    parts = [
        f"Fix the following security vulnerability in `{project_name}`:",
        "",
        f"- **Finding:** {finding.title}",
        f"- **Severity:** {str(finding.severity).upper()} ({taxonomy})",
        f"- **Location:** `{loc}`",
    ]
    if finding.message:
        parts.append(f"- **Details:** {str(finding.message).strip()[:600]}")
    if snippet_block:
        parts.extend(["", "Relevant code context:", "```", snippet_block[:2500], "```"])
    parts.extend(["", "Required remediation checklist:", steps_md])
    if remediation_kind == "code_fix" and unified_diff.strip():
        parts.extend(["", "Candidate patch for reference:", "```diff", unified_diff.strip()[:2500], "```"])
    parts.extend(
        [
            "",
            "Constraints:",
            "- Preserve existing public behavior and unrelated code.",
            "- Do not bypass, weaken, or suppress security rules; fix the root cause.",
            "- Add or update a regression test verifying the fix, and run tests to confirm everything passes.",
        ]
    )
    return "\n".join(parts)


def _assess_remediation(
    finding: Any,
    *,
    project_name: str,
    file_info: dict[str, Any] | None,
    target_path: str | None,
    code_ctx: str | None,
    unified_diff: str,
    det_applicable: bool,
    ai_generated: bool,
) -> dict[str, Any]:
    pkg, installed_ver, fixed_ver = _extract_sca_metadata(finding)
    family = (finding.vuln_family or "").lower()
    is_secret = family in ("secret", "secrets")
    is_dast = finding.engine == "veritas_dast"
    is_sca = family in ("sca", "dependency", "license") or bool(pkg)
    allow_direct_diff = (
        (ai_generated or det_applicable)
        and not is_secret
        and not is_dast
        and "# remediated per VERITAS" not in unified_diff
        and "# Loaded securely from environment" not in unified_diff
    )
    changed_lines = _diff_change_counts(unified_diff)

    dry_run_ok = False
    patch_method = "none"
    syntax_ok = True
    if file_info and target_path:
        if is_sca:
            sca_patched = _apply_sca_update(
                file_info["content"],
                target_file=target_path,
                pkg=pkg,
                fixed_ver=fixed_ver,
            )
            if sca_patched:
                syntax_ok = _check_patched_syntax(target_path, sca_patched)
                if syntax_ok:
                    dry_run_ok = True
                    patch_method = "sca_manifest"
                else:
                    patch_method = "syntax_error"
        if not dry_run_ok and allow_direct_diff:
            diff_patched = _apply_unified_diff(
                file_info["content"],
                unified_diff,
                hint_line=finding.line_start,
            )
            if diff_patched:
                syntax_ok = _check_patched_syntax(target_path, diff_patched)
                if syntax_ok:
                    dry_run_ok = True
                    patch_method = "diff_dry_run"
                else:
                    patch_method = "syntax_error"
            elif patch_method == "none":
                patch_method = "unmatched"

    if is_secret:
        remediation_kind = "guided_todo"
        confidence = "low"
        confidence_score = 35
        confidence_reason = (
            "Exposed secrets require credential rotation, environment/vault wiring across references, "
            "and optional Git history cleanup rather than a single-line patch."
        )
    elif is_dast:
        remediation_kind = "guided_todo"
        confidence = "low"
        confidence_score = 40
        confidence_reason = (
            "DAST findings require server middleware or reverse-proxy configuration changes "
            "rather than an isolated file diff."
        )
    elif (patch_method == "sca_manifest" and syntax_ok) or (is_sca and det_applicable and file_info is None):
        major_bump = _is_major_semver_bump(installed_ver, fixed_ver)
        remediation_kind = "code_fix"
        if major_bump:
            confidence = "medium"
            confidence_score = 72
            confidence_reason = (
                f"Dependency bump ({pkg}: {installed_ver or '?'} -> {fixed_ver}) crosses a major version — "
                "check breaking API changes before merging."
            )
        elif dry_run_ok:
            confidence = "high"
            confidence_score = 95
            confidence_reason = (
                f"Verified non-breaking manifest upgrade ({pkg} -> {fixed_ver}) matched cleanly in {target_path}."
            )
        else:
            confidence = "high"
            confidence_score = 88
            confidence_reason = f"Deterministic manifest upgrade ready ({pkg} -> {fixed_ver})."
    elif patch_method == "diff_dry_run" and syntax_ok:
        if changed_lines <= 16:
            remediation_kind = "code_fix"
            confidence = "high"
            confidence_score = 88
            confidence_reason = (
                f"Localized {changed_lines}-line patch verified cleanly against {target_path}."
            )
        elif changed_lines <= 32:
            remediation_kind = "code_fix"
            confidence = "medium"
            confidence_score = 70
            confidence_reason = (
                f"Moderate {changed_lines}-line patch matched {target_path}; review edge cases before merging."
            )
        else:
            remediation_kind = "guided_todo"
            confidence = "low"
            confidence_score = 45
            confidence_reason = (
                f"Large change ({changed_lines} modified lines) exceeds safe single-PR auto-patch scope — "
                "use the TODO checklist and AI prompt in your editor."
            )
    elif ai_generated and allow_direct_diff and file_info is None:
        if changed_lines <= 20:
            remediation_kind = "code_fix"
            confidence = "medium"
            confidence_score = 68
            confidence_reason = (
                "AI-generated localized patch ready for review (live file check skipped without linked repo content)."
            )
        else:
            remediation_kind = "guided_todo"
            confidence = "low"
            confidence_score = 40
            confidence_reason = (
                "Broad code change without live file verification; follow the TODO steps or paste the AI prompt."
            )
    elif patch_method == "syntax_error":
        remediation_kind = "guided_todo"
        confidence = "low"
        confidence_score = 25
        confidence_reason = (
            f"Candidate patch failed syntax validation on {target_path or 'target file'}; use the guided TODO and AI prompt instead."
        )
    elif patch_method == "unmatched":
        remediation_kind = "guided_todo"
        confidence = "low"
        confidence_score = 35
        confidence_reason = (
            f"Candidate diff hunks did not match {target_path or 'target file'} cleanly; follow the TODO checklist or paste the AI prompt in your IDE."
        )
    else:
        remediation_kind = "guided_todo"
        confidence = "low"
        confidence_score = 35
        confidence_reason = (
            "Multi-file context or manual architecture changes are required to safely remediate this finding."
        )

    todo_steps = _build_todo_checklist(finding, target_path=target_path)
    ai_fix_prompt = _build_ai_fix_prompt(
        finding,
        project_name=project_name,
        target_path=target_path,
        code_ctx=code_ctx,
        unified_diff=unified_diff,
        todo_steps=todo_steps,
        remediation_kind=remediation_kind,
    )
    return {
        "remediation_kind": remediation_kind,
        "confidence": confidence,
        "confidence_score": confidence_score,
        "confidence_reason": confidence_reason,
        "diff_verified": dry_run_ok,
        "allow_direct_diff": allow_direct_diff,
        "todo_steps": todo_steps,
        "ai_fix_prompt": ai_fix_prompt,
    }


def _resolve_target_repo_file(
    db: Session,
    user: Any,
    *,
    full_name: str | None,
    base_branch: str | None,
    finding: Any,
) -> tuple[str | None, dict[str, Any] | None]:
    rel = _repo_relative_path(finding.file_path)
    if not rel or not full_name:
        return rel, None
    candidate = rel
    base_name = rel.rsplit("/", 1)[-1].lower()
    if base_name in _LOCKFILE_TO_MANIFEST:
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        manifest = _LOCKFILE_TO_MANIFEST[base_name]
        candidate = f"{parent}/{manifest}".lstrip("/") if parent else manifest
    try:
        info = github_svc.get_repo_file_content(
            db,
            user,
            full_name=full_name,
            path=candidate,
            ref=base_branch,
        )
        return candidate, info
    except Exception as exc:
        logger.debug("Repo context lookup skipped for %s: %s", candidate, str(exc)[:160])
        return candidate, None


def _build_plan_core(
    db: Session,
    user: Any,
    finding: Any,
    scan: Any,
    project: Any,
    *,
    include_remote_context: bool = True,
) -> tuple[dict[str, Any], dict[str, Any] | None, str | None, bool]:
    tag = _sanitize_branch_slug(finding.cwe or finding.cve_id or finding.vuln_family or "vuln")
    branch_name = f"veritas/fix-{tag}-{finding.id[:6]}"
    commit_message = (
        f"fix(security): remediate {finding.title[:56]} "
        f"[{finding.cve_id or finding.cwe or finding.rule_id or finding.engine}]"
    )
    unified_diff, det_applicable = _build_deterministic_diff(finding)
    ai_generated = False

    base_branch = scan.ref or project.github_default_branch or "main"
    target_path, file_info = (
        _resolve_target_repo_file(
            db,
            user,
            full_name=project.github_repo_full_name,
            base_branch=base_branch,
            finding=finding,
        )
        if include_remote_context and project.github_repo_full_name and os.getenv("APP_ENV") != "test"
        else (_repo_relative_path(finding.file_path), None)
    )

    code_ctx = _context_window_from_file(file_info["content"], finding.line_start) if file_info else None
    llm_diff = _llm_refine_diff(finding, code_context=code_ctx)
    if llm_diff:
        unified_diff = llm_diff
        ai_generated = True

    epss_str = f"{(finding.epss_score * 100):.1f}%" if finding.epss_score is not None else "N/A"
    kev_badge = "YES (CISA KEV Active Exploit)" if getattr(finding, "is_kev", False) else "No"

    assessment = _assess_remediation(
        finding,
        project_name=project.name,
        file_info=file_info,
        target_path=target_path,
        code_ctx=code_ctx,
        unified_diff=unified_diff,
        det_applicable=det_applicable,
        ai_generated=ai_generated,
    )

    pr_title = f"[VERITAS Security Fix] {finding.title[:72]}"
    pr_body = (
        f"## Automated Security Remediation Plan\n\n"
        f"- **Project:** {project.name}\n"
        f"- **Finding:** {finding.title}\n"
        f"- **Severity / Priority:** `{finding.severity.upper()}` (Priority `{getattr(finding, 'effective_priority_score', finding.risk_score):.1f}/10`)\n"
        f"- **AutoFix Confidence:** `{assessment['confidence'].upper()} ({assessment['confidence_score']}%)` — {assessment['confidence_reason']}\n"
        f"- **Taxonomy:** `{finding.cwe or 'N/A'}` · `{finding.owasp_category or 'N/A'}` · `{finding.cve_id or 'N/A'}`\n"
        f"- **CISA KEV Status:** {kev_badge} · **FIRST EPSS:** `{epss_str}`\n"
        f"- **Location:** `{finding.file_path or scan.target}{':' + str(finding.line_start) if finding.line_start else ''}`\n\n"
        f"### Proposed Patch\n"
        f"```diff\n{unified_diff.strip()}\n```\n\n"
        f"### Verification Checklist\n"
        + "\n".join(f"- [ ] {step}" for step in assessment["todo_steps"])
        + "\n"
    )

    plan = {
        "finding_id": finding.id,
        "scan_id": scan.id,
        "project_id": project.id,
        "branch_name": branch_name,
        "commit_message": commit_message,
        "pr_title": pr_title,
        "pr_body": pr_body,
        "unified_diff": unified_diff,
        "can_open_pr": bool(project.github_repo_full_name),
        "remediation_kind": assessment["remediation_kind"],
        "confidence": assessment["confidence"],
        "confidence_score": assessment["confidence_score"],
        "confidence_reason": assessment["confidence_reason"],
        "diff_verified": assessment["diff_verified"],
        "target_file": target_path,
        "todo_steps": assessment["todo_steps"],
        "ai_fix_prompt": assessment["ai_fix_prompt"],
        "remediation_pr_url": getattr(finding, "remediation_pr_url", None),
        "remediation_pr_number": getattr(finding, "remediation_pr_number", None),
        "remediation_pr_state": getattr(finding, "remediation_pr_state", None),
        "remediation_branch": getattr(finding, "remediation_branch", None),
    }
    return plan, file_info, target_path, assessment["allow_direct_diff"]


def generate_finding_fix_plan(
    db: Session,
    user: Any,
    finding_id: str,
) -> dict[str, Any]:
    """
    Generates a ready-to-apply Git remediation plan (`branch_name`, `commit_message`,
    `unified_diff`, `pr_title`, `pr_body`) for a finding, enforcing project RBAC.
    """
    finding = get_finding(db, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    scan, project = get_owned_scan(db, user, finding.scan_id)
    repo_user = github_svc.resolve_repo_owner_user(db, user, project)
    plan, _, _, _ = _build_plan_core(db, repo_user, finding, scan, project)
    return plan


def create_finding_fix_pr(
    db: Session,
    user: Any,
    finding_id: str,
    *,
    unified_diff: str | None = None,
    branch_name: str | None = None,
    commit_message: str | None = None,
    pr_title: str | None = None,
    pr_body: str | None = None,
    base_branch: str | None = None,
    allow_spec_pr: bool = True,
) -> dict[str, Any]:
    """Create a branch, commit remediation changes, and open a real Pull Request on GitHub."""
    finding = get_finding(db, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    scan, project = get_owned_scan(db, user, finding.scan_id, require_write=True)
    if not project.github_repo_full_name:
        raise HTTPException(
            status_code=400,
            detail="This project does not have a linked GitHub repository. Attach a GitHub repository first.",
        )

    repo_user = github_svc.resolve_repo_owner_user(db, user, project)
    plan, _, _ = (None, None, None)
    resolved_base = (base_branch or scan.ref or project.github_default_branch or "main").strip()
    if unified_diff and branch_name and commit_message and pr_title and pr_body:
        plan = {
            "branch_name": branch_name,
            "commit_message": commit_message,
            "pr_title": pr_title,
            "pr_body": pr_body,
            "unified_diff": unified_diff,
        }
        target_path, file_info = _resolve_target_repo_file(
            db,
            repo_user,
            full_name=project.github_repo_full_name,
            base_branch=resolved_base,
            finding=finding,
        )
        allow_direct_diff = "# remediated per VERITAS" not in unified_diff and "# Loaded securely from environment" not in unified_diff
    else:
        plan, file_info, target_path, allow_direct_diff = _build_plan_core(
            db,
            repo_user,
            finding,
            scan,
            project,
            include_remote_context=True,
        )
        if unified_diff:
            plan["unified_diff"] = unified_diff
        if branch_name:
            plan["branch_name"] = branch_name
        if commit_message:
            plan["commit_message"] = commit_message
        if pr_title:
            plan["pr_title"] = pr_title
        if pr_body:
            plan["pr_body"] = pr_body

    # When target file was not loaded during unit tests (mocked github calls), try loading explicitly now.
    if file_info is None and target_path:
        try:
            file_info = github_svc.get_repo_file_content(
                db,
                repo_user,
                full_name=project.github_repo_full_name,
                path=target_path,
                ref=resolved_base,
            )
        except Exception as exc:
            logger.debug("Target repo file fetch skipped for %s: %s", target_path, str(exc)[:160])

    code_ctx = _context_window_from_file(file_info["content"], finding.line_start) if file_info else None
    _, det_applicable = _build_deterministic_diff(finding)
    assessment = _assess_remediation(
        finding,
        project_name=project.name,
        file_info=file_info,
        target_path=target_path,
        code_ctx=code_ctx,
        unified_diff=plan["unified_diff"],
        det_applicable=det_applicable,
        ai_generated=allow_direct_diff and not det_applicable,
    )

    patch_mode = "remediation_plan"
    commit_target_path: str | None = None
    commit_content: str | None = None
    commit_file_sha: str | None = None

    if file_info and target_path:
        pkg, _, fixed_ver = _extract_sca_metadata(finding)
        sca_patched = _apply_sca_update(
            file_info["content"],
            target_file=target_path,
            pkg=pkg,
            fixed_ver=fixed_ver,
        )
        if sca_patched and _check_patched_syntax(target_path, sca_patched):
            commit_target_path = target_path
            commit_content = sca_patched
            commit_file_sha = file_info.get("sha")
            patch_mode = "source_patch"
        elif allow_direct_diff:
            diff_patched = _apply_unified_diff(
                file_info["content"],
                plan["unified_diff"],
                hint_line=finding.line_start,
            )
            if diff_patched and _check_patched_syntax(target_path, diff_patched):
                commit_target_path = target_path
                commit_content = diff_patched
                commit_file_sha = file_info.get("sha")
                patch_mode = "source_patch"

    if not commit_target_path or commit_content is None:
        if not allow_spec_pr:
            raise HTTPException(
                status_code=422,
                detail="Automated code patch could not be safely applied; follow the guided TODO checklist or use Copy AI Fix Prompt.",
            )
        slug = _sanitize_branch_slug(finding.cwe or finding.cve_id or finding.rule_id or finding.title)
        commit_target_path = f".veritas/remediations/{slug}-{finding.id[:8]}.md"
        commit_content = (
            f"# VERITAS Security Remediation — {finding.title}\n\n"
            f"- **Finding ID:** `{finding.id}`\n"
            f"- **Severity:** `{finding.severity.upper()}`\n"
            f"- **Source Path:** `{finding.file_path or scan.target}`\n\n"
            f"{plan['pr_body'].strip()}\n"
        )
        commit_file_sha = None
        patch_mode = "remediation_plan"

    final_body = plan["pr_body"]
    if patch_mode == "source_patch":
        final_body = f"{final_body}\n- [x] Applied patch directly to `{commit_target_path}`\n"
    else:
        final_body = (
            f"{final_body}\n> **Note:** Auto-patching could not unambiguously modify `{finding.file_path or 'the target'}` "
            f"in place, so this PR adds an actionable remediation spec at `{commit_target_path}`.\n"
        )

    pr_result = github_svc.create_remediation_pr(
        db,
        repo_user,
        full_name=project.github_repo_full_name,
        base_branch=resolved_base,
        branch_name=plan["branch_name"],
        file_path=commit_target_path,
        file_content=commit_content,
        file_sha=commit_file_sha,
        commit_message=plan["commit_message"],
        pr_title=plan["pr_title"],
        pr_body=final_body,
        verify_owner_repo_id=project.github_repo_id,
        as_bot=True,
        labels=["veritas-autofix", "security"],
    )

    updated_finding = append_finding_remediation_pr(
        db,
        finding.id,
        pr_url=pr_result["pr_url"],
        pr_number=pr_result["pr_number"],
        branch_name=pr_result["branch_name"],
        pr_state=pr_result.get("pr_state") or "open",
        actor_user_id=user.id,
        commit=True,
    )
    assert updated_finding is not None

    log_action(
        "REMEDIATION",
        "pr_created",
        actor=user.email,
        target=project.github_repo_full_name,
        status=updated_finding.remediation_pr_state or "open",
        extra={
            "finding_id": updated_finding.id,
            "pr_number": updated_finding.remediation_pr_number,
            "branch": updated_finding.remediation_branch,
            "patch_mode": patch_mode,
        },
    )

    return {
        "finding_id": updated_finding.id,
        "scan_id": scan.id,
        "project_id": project.id,
        "pr_url": pr_result["pr_url"],
        "pr_number": pr_result["pr_number"],
        "pr_state": pr_result.get("pr_state") or "open",
        "branch_name": pr_result["branch_name"],
        "base_branch": pr_result["base_branch"],
        "target_file": commit_target_path,
        "patch_mode": patch_mode,
        "actor_mode": pr_result.get("actor_mode") or "oauth_bot_identity",
        "install_url": pr_result.get("install_url"),
        "reused_existing": bool(pr_result.get("reused_existing")),
        "commit_message": plan["commit_message"],
        "pr_title": plan["pr_title"],
        "pr_body": final_body,
        "unified_diff": plan["unified_diff"],
        "remediation_kind": "code_fix" if patch_mode == "source_patch" else assessment["remediation_kind"],
        "confidence": assessment["confidence"] if patch_mode == "source_patch" else "low",
        "confidence_score": assessment["confidence_score"] if patch_mode == "source_patch" else min(assessment["confidence_score"], 45),
        "confidence_reason": (
            assessment["confidence_reason"]
            if patch_mode == "source_patch"
            else "Fallback tracking spec created because source file could not be safely auto-patched."
        ),
        "diff_verified": patch_mode == "source_patch",
        "todo_steps": assessment["todo_steps"],
        "ai_fix_prompt": assessment["ai_fix_prompt"],
        "finding": public_finding(updated_finding),
    }
