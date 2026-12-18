"""VERITAS AutoFix Bot (`veritas-autofix[bot]`): batch PR remediation, post-scan automation & PR slash commands."""

from __future__ import annotations

import difflib
import logging
from collections import defaultdict
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.logging import log_action
from app.services import github as github_svc
from app.services import notifications as notif_svc
from app.services import remediation as remediation_svc
from app.services.store_autofix import (
    append_autofix_pr_state_by_number,
    get_project_autofix_policy,
    list_autofix_jobs,
    record_autofix_job,
)
from app.services.store_common import AutofixJobView, FindingView, ProjectAutofixPolicyView, ProjectView, ScanView
from app.services.store_projects import list_projects
from app.services.store_scans import append_finding_remediation_pr, list_scan_findings, list_scans
from app.services.ws_hub import workspace_broadcaster

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_SCA_FAMILIES = {"sca", "dependency", "license"}
_IAC_FAMILIES = {"iac", "container", "k8s", "kubernetes", "terraform", "ci"}
_ALLOWED_PR_COMMAND_ASSOC = {"OWNER", "MEMBER", "COLLABORATOR"}


def public_autofix_policy(policy: ProjectAutofixPolicyView) -> dict[str, Any]:
    return {
        "project_id": policy.project_id,
        "version_seq": policy.version_seq,
        "enabled": policy.enabled,
        "auto_open_pr_on_scan": policy.auto_open_pr_on_scan,
        "batch_manifest_prs": policy.batch_manifest_prs,
        "min_severity": policy.min_severity,
        "max_prs_per_scan": policy.max_prs_per_scan,
        "include_sca": policy.include_sca,
        "include_sast": policy.include_sast,
        "include_iac": policy.include_iac,
        "pr_commands_enabled": policy.pr_commands_enabled,
        "actor_user_id": policy.actor_user_id,
        "updated_at": policy.updated_at.isoformat().replace("+00:00", "Z") if policy.updated_at else None,
    }


def public_autofix_job(job: AutofixJobView, *, project_name: str | None = None) -> dict[str, Any]:
    return {
        "id": job.id,
        "project_id": job.project_id,
        "project_name": project_name,
        "scan_id": job.scan_id,
        "trigger_source": job.trigger_source,
        "mode": job.mode,
        "target_file": job.target_file,
        "finding_ids": job.finding_ids,
        "triggered_by_user_id": job.triggered_by_user_id,
        "status": job.status,
        "pr_url": job.pr_url,
        "pr_number": job.pr_number,
        "branch_name": job.branch_name,
        "base_branch": job.base_branch,
        "actor_mode": job.actor_mode,
        "patch_count": job.patch_count,
        "error_message": job.error_message,
        "summary_text": job.summary_text,
        "created_at": job.created_at.isoformat().replace("+00:00", "Z"),
        "updated_at": job.updated_at.isoformat().replace("+00:00", "Z"),
    }


def autofix_bot_status(db: Session, *, project_ids: list[str] | None = None) -> dict[str, Any]:
    base = github_svc.github_app_status()
    jobs = list_autofix_jobs(db, project_ids=project_ids, limit=250)
    open_prs = sum(1 for j in jobs if j.status in {"opened", "reused"})
    merged_prs = sum(1 for j in jobs if j.status == "merged")
    patched_findings = sum(j.patch_count for j in jobs if j.status in {"opened", "reused", "merged"})
    return {
        **base,
        "totals": {
            "jobs": len(jobs),
            "open_prs": open_prs,
            "merged_prs": merged_prs,
            "patched_findings": patched_findings,
        },
    }


def _severity_allows(finding_sev: str, min_sev: str) -> bool:
    return _SEVERITY_RANK.get((finding_sev or "info").lower(), 0) >= _SEVERITY_RANK.get((min_sev or "high").lower(), 3)


def _category_allows(finding: FindingView, policy: ProjectAutofixPolicyView) -> bool:
    fam = (finding.vuln_family or "other").lower()
    if fam in _SCA_FAMILIES:
        return policy.include_sca
    if fam in _IAC_FAMILIES:
        return policy.include_iac
    if fam == "secret":
        return False  # Never auto-rewrite secrets silently without explicit operator review
    return policy.include_sast


def _finding_eligible(finding: FindingView, policy: ProjectAutofixPolicyView, *, min_sev: str) -> bool:
    if (finding.status or "open") != "open":
        return False
    if finding.remediation_pr_url and finding.remediation_pr_state == "open":
        return False
    if not _severity_allows(finding.severity, min_sev):
        return False
    return _category_allows(finding, policy)


def _resolve_manifest_path(finding: FindingView) -> str | None:
    rel = remediation_svc._repo_relative_path(finding.file_path)  # noqa: SLF001
    if not rel:
        return None
    base_name = rel.rsplit("/", 1)[-1].lower()
    if base_name in remediation_svc._LOCKFILE_TO_MANIFEST:  # noqa: SLF001
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        manifest = remediation_svc._LOCKFILE_TO_MANIFEST[base_name]  # noqa: SLF001
        return f"{parent}/{manifest}".lstrip("/") if parent else manifest
    if base_name == "package.json" or ("requirements" in base_name and base_name.endswith(".txt")):
        return rel
    return None


def _run_batch_manifest_pr(
    db: Session,
    *,
    repo_user: Any,
    actor_user_id: str | None,
    project: ProjectView,
    scan: ScanView,
    manifest_path: str,
    group_findings: list[FindingView],
    base_branch: str,
    trigger_source: str,
) -> tuple[AutofixJobView | None, set[str]]:
    """Patch all upgradeable SCA findings in one manifest file into a single bot PR."""
    try:
        file_info = github_svc.get_repo_file_content(
            db,
            repo_user,
            full_name=project.github_repo_full_name or "",
            path=manifest_path,
            ref=base_branch,
        )
    except Exception as exc:
        logger.debug("Manifest fetch failed for %s: %s", manifest_path, str(exc)[:160])
        return None, set()

    if not file_info or not file_info.get("content"):
        return None, set()

    original_text = file_info["content"]
    working_text = original_text
    patched_findings: list[FindingView] = []
    seen_pkgs: set[str] = set()
    upgrade_lines: list[str] = []

    for f in group_findings:
        pkg, old_ver, fixed_ver = remediation_svc._extract_sca_metadata(f)  # noqa: SLF001
        if not pkg or not fixed_ver:
            continue
        pkg_key = pkg.lower()
        if pkg_key in seen_pkgs:
            # Also mark duplicate CVEs targeting the same already-bumped package
            patched_findings.append(f)
            continue
        updated = remediation_svc._apply_sca_update(  # noqa: SLF001
            working_text,
            target_file=manifest_path,
            pkg=pkg,
            fixed_ver=fixed_ver,
        )
        if updated and updated != working_text:
            working_text = updated
            seen_pkgs.add(pkg_key)
            patched_findings.append(f)
            ident = f.cve_id or f.rule_id or f.title[:40]
            upgrade_lines.append(f"| `{pkg}` | `{old_ver or 'installed'}` | `{fixed_ver}` | `{ident}` | `{f.severity.upper()}` |")

    if working_text == original_text or not patched_findings:
        return None, set()

    diff_text = "".join(
        difflib.unified_diff(
            original_text.splitlines(keepends=True),
            working_text.splitlines(keepends=True),
            fromfile=f"a/{manifest_path}",
            tofile=f"b/{manifest_path}",
        )
    )
    slug = remediation_svc._sanitize_branch_slug(manifest_path.replace("/", "-"))  # noqa: SLF001
    branch_name = f"veritas/autofix-{slug}-{scan.id[:6]}"
    pkg_cnt = len(seen_pkgs)
    pr_title = f"[veritas-autofix] Upgrade {pkg_cnt} vulnerable package{'s' if pkg_cnt != 1 else ''} in {manifest_path}"
    commit_msg = f"fix(security): upgrade {pkg_cnt} dependencies in {manifest_path} [veritas-autofix]"
    pr_body = (
        f"## VERITAS AutoFix Bot — Dependency Remediation\n\n"
        f"**Project:** {project.name} · **Scan:** `{scan.id[:8]}` · **Manifest:** `{manifest_path}`\n\n"
        f"| Package | Current | Patched | Advisory | Severity |\n"
        f"| --- | --- | --- | --- | --- |\n"
        + "\n".join(upgrade_lines)
        + f"\n\n<details>\n<summary>Unified diff ({len(patched_findings)} findings addressed)</summary>\n\n"
        f"```diff\n{diff_text.strip()}\n```\n</details>\n\n"
        f"---\n"
        f"Generated automatically by `{github_svc.github_app_status()['bot_name']}`."
    )

    try:
        pr_res = github_svc.create_remediation_pr(
            db,
            repo_user,
            full_name=project.github_repo_full_name or "",
            base_branch=base_branch,
            branch_name=branch_name,
            file_path=manifest_path,
            file_content=working_text,
            file_sha=file_info.get("sha"),
            commit_message=commit_msg,
            pr_title=pr_title,
            pr_body=pr_body,
            verify_owner_repo_id=project.github_repo_id,
            as_bot=True,
            labels=["veritas-autofix", "security"],
        )
    except HTTPException as exc:
        job = record_autofix_job(
            db,
            project_id=project.id,
            scan_id=scan.id,
            trigger_source=trigger_source,
            mode="batch_manifest",
            target_file=manifest_path,
            finding_ids=[f.id for f in patched_findings],
            triggered_by_user_id=actor_user_id,
            status="failed",
            actor_mode=github_svc.github_app_status()["default_mode"],
            patch_count=0,
            error_message=str(exc.detail)[:800],
            summary_text=f"Failed batch manifest PR for {manifest_path}",
            commit=True,
        )
        return job, set()
    except Exception as exc:
        job = record_autofix_job(
            db,
            project_id=project.id,
            scan_id=scan.id,
            trigger_source=trigger_source,
            mode="batch_manifest",
            target_file=manifest_path,
            finding_ids=[f.id for f in patched_findings],
            triggered_by_user_id=actor_user_id,
            status="failed",
            actor_mode=github_svc.github_app_status()["default_mode"],
            patch_count=0,
            error_message=str(exc)[:800],
            summary_text=f"Failed batch manifest PR for {manifest_path}",
            commit=True,
        )
        return job, set()

    for f in patched_findings:
        append_finding_remediation_pr(
            db,
            f.id,
            pr_url=pr_res["pr_url"],
            pr_number=pr_res["pr_number"],
            branch_name=pr_res["branch_name"],
            pr_state=pr_res.get("pr_state") or "open",
            actor_user_id=actor_user_id,
            commit=False,
        )

    status_val = "reused" if pr_res.get("reused_existing") else "opened"
    job = record_autofix_job(
        db,
        project_id=project.id,
        scan_id=scan.id,
        trigger_source=trigger_source,
        mode="batch_manifest",
        target_file=manifest_path,
        finding_ids=[f.id for f in patched_findings],
        triggered_by_user_id=actor_user_id,
        status=status_val,
        pr_url=pr_res["pr_url"],
        pr_number=pr_res["pr_number"],
        branch_name=pr_res["branch_name"],
        base_branch=pr_res.get("base_branch") or base_branch,
        actor_mode=pr_res.get("actor_mode") or "oauth_bot_identity",
        patch_count=len(patched_findings),
        summary_text=f"Upgraded {pkg_cnt} dependencies ({len(patched_findings)} CVEs) in {manifest_path}",
        commit=True,
    )
    return job, {f.id for f in patched_findings}


def run_autofix_for_scan(
    db: Session,
    actor_user: Any,
    scan: ScanView,
    project: ProjectView,
    *,
    trigger_source: str = "manual_batch",
    min_severity: str | None = None,
    max_prs: int | None = None,
) -> dict[str, Any]:
    """Execute VERITAS AutoFix Bot across qualifying findings in `scan`."""
    if not project.github_repo_full_name:
        raise HTTPException(
            status_code=400,
            detail="This project does not have a linked GitHub repository. Attach a GitHub repository first.",
        )

    policy = get_project_autofix_policy(db, project.id)
    eff_min_sev = (min_severity or policy.min_severity or "high").strip().lower()
    if eff_min_sev not in {"critical", "high", "medium", "low"}:
        eff_min_sev = "high"
    eff_max_prs = policy.max_prs_per_scan if max_prs is None else min(max(int(max_prs), 1), 10)

    all_findings = list_scan_findings(db, scan.id)
    eligible = [f for f in all_findings if _finding_eligible(f, policy, min_sev=eff_min_sev)]
    eligible.sort(
        key=lambda f: (
            1 if getattr(f, "is_kev", False) else 0,
            float(getattr(f, "effective_priority_score", 0.0) or f.risk_score or 0.0),
            _SEVERITY_RANK.get((f.severity or "info").lower(), 0),
        ),
        reverse=True,
    )

    repo_user = github_svc.resolve_repo_owner_user(db, actor_user, project)
    base_branch = (scan.ref or project.github_default_branch or "main").strip()
    actor_user_id = getattr(actor_user, "id", None)
    jobs_out: list[AutofixJobView] = []
    handled_finding_ids: set[str] = set()
    prs_used = 0

    # 1. Batch SCA findings per manifest when batch_manifest_prs is active
    if policy.batch_manifest_prs:
        by_manifest: dict[str, list[FindingView]] = defaultdict(list)
        for f in eligible:
            if (f.vuln_family or "other").lower() not in _SCA_FAMILIES:
                continue
            pkg, _, fixed_ver = remediation_svc._extract_sca_metadata(f)  # noqa: SLF001
            mpath = _resolve_manifest_path(f)
            if mpath and pkg and fixed_ver:
                by_manifest[mpath].append(f)

        for mpath, group in by_manifest.items():
            if prs_used >= eff_max_prs:
                break
            job, patched_ids = _run_batch_manifest_pr(
                db,
                repo_user=repo_user,
                actor_user_id=actor_user_id,
                project=project,
                scan=scan,
                manifest_path=mpath,
                group_findings=group,
                base_branch=base_branch,
                trigger_source=trigger_source,
            )
            if job is not None:
                jobs_out.append(job)
                if job.status in {"opened", "reused"}:
                    prs_used += 1
                    handled_finding_ids.update(patched_ids)

    # 2. Individual finding PRs for remaining qualifying findings up to eff_max_prs
    for f in eligible:
        if prs_used >= eff_max_prs:
            break
        if f.id in handled_finding_ids:
            continue
        try:
            res = remediation_svc.create_finding_fix_pr(
                db,
                repo_user,
                f.id,
                base_branch=base_branch,
            )
            status_val = "reused" if res.get("reused_existing") else "opened"
            job = record_autofix_job(
                db,
                project_id=project.id,
                scan_id=scan.id,
                trigger_source=trigger_source,
                mode=str(res.get("patch_mode") or "single_finding"),
                target_file=res.get("target_file"),
                finding_ids=[f.id],
                triggered_by_user_id=actor_user_id,
                status=status_val,
                pr_url=res.get("pr_url"),
                pr_number=res.get("pr_number"),
                branch_name=res.get("branch_name"),
                base_branch=res.get("base_branch") or base_branch,
                actor_mode=str(res.get("actor_mode") or "oauth_bot_identity"),
                patch_count=1,
                summary_text=f"PR #{res.get('pr_number')} ({res.get('patch_mode')}): {f.title[:160]}",
                commit=True,
            )
            jobs_out.append(job)
            if status_val in {"opened", "reused"}:
                prs_used += 1
                handled_finding_ids.add(f.id)
        except HTTPException as exc:
            job = record_autofix_job(
                db,
                project_id=project.id,
                scan_id=scan.id,
                trigger_source=trigger_source,
                mode="single_finding",
                target_file=f.file_path,
                finding_ids=[f.id],
                triggered_by_user_id=actor_user_id,
                status="failed",
                actor_mode=github_svc.github_app_status()["default_mode"],
                patch_count=0,
                error_message=str(exc.detail)[:800],
                summary_text=f"Could not open PR for {f.title[:160]}",
                commit=True,
            )
            jobs_out.append(job)
        except Exception as exc:
            logger.debug("AutoFix Bot individual PR failed for finding %s: %s", f.id, str(exc)[:180])
            job = record_autofix_job(
                db,
                project_id=project.id,
                scan_id=scan.id,
                trigger_source=trigger_source,
                mode="single_finding",
                target_file=f.file_path,
                finding_ids=[f.id],
                triggered_by_user_id=actor_user_id,
                status="failed",
                actor_mode=github_svc.github_app_status()["default_mode"],
                patch_count=0,
                error_message=str(exc)[:800],
                summary_text=f"Could not open PR for {f.title[:160]}",
                commit=True,
            )
            jobs_out.append(job)

    opened_count = sum(1 for j in jobs_out if j.status == "opened")
    if opened_count > 0 and trigger_source in {"scan_completed", "pr_command"}:
        try:
            owner_id = project.owner_user_id
            notif_svc.create_notification(
                db,
                user_id=owner_id,
                project_id=project.id,
                scan_id=scan.id,
                category="scan",
                priority="normal",
                title=f"veritas-autofix opened {opened_count} remediation PR{'s' if opened_count != 1 else ''}",
                body=(
                    f"VERITAS AutoFix Bot opened {opened_count} Pull Request{'s' if opened_count != 1 else ''} "
                    f"for {project.name} covering {len(handled_finding_ids)} finding(s)."
                ),
                action_url="/user/autofix",
                action_label="View AutoFix PRs",
                commit=True,
            )
            workspace_broadcaster.emit_threadsafe(
                owner_id,
                {
                    "type": "autofix_completed",
                    "project_id": project.id,
                    "scan_id": scan.id,
                    "opened_prs": opened_count,
                },
            )
        except Exception:
            pass

    log_action(
        "AUTOFIX_BOT",
        "run_completed",
        actor=getattr(actor_user, "email", "system"),
        target=project.github_repo_full_name or project.name,
        extra={
            "project_id": project.id,
            "scan_id": scan.id,
            "trigger_source": trigger_source,
            "eligible": len(eligible),
            "prs_opened_or_reused": prs_used,
            "findings_patched": len(handled_finding_ids),
        },
    )

    return {
        "project_id": project.id,
        "scan_id": scan.id,
        "trigger_source": trigger_source,
        "eligible_count": len(eligible),
        "patched_findings_count": len(handled_finding_ids),
        "prs_opened": opened_count,
        "prs_reused": sum(1 for j in jobs_out if j.status == "reused"),
        "prs_failed": sum(1 for j in jobs_out if j.status == "failed"),
        "jobs": [public_autofix_job(j, project_name=project.name) for j in jobs_out],
    }


def maybe_run_autofix_after_scan(
    db: Session,
    actor_user: Any,
    scan: ScanView,
    project: ProjectView,
) -> dict[str, Any] | None:
    """Fail-open post-scan hook when AutoFix Bot automation is enabled on a project."""
    if not project.github_repo_full_name or scan.cancel_requested:
        return None
    policy = get_project_autofix_policy(db, project.id)
    if not (policy.enabled and policy.auto_open_pr_on_scan):
        return None
    try:
        return run_autofix_for_scan(
            db,
            actor_user,
            scan,
            project,
            trigger_source="scan_completed",
        )
    except Exception as exc:
        logger.warning("Post-scan VERITAS AutoFix skipped for scan %s: %s", scan.id, str(exc)[:200])
        return None


def handle_github_pull_request_event(
    db: Session,
    *,
    payload: dict[str, Any],
    project: ProjectView,
) -> dict[str, Any]:
    """Track merged/closed PR status on `veritas-autofix` Pull Requests via GitHub webhook."""
    action = (payload.get("action") or "").strip().lower()
    pr = payload.get("pull_request") or {}
    pr_number = pr.get("number")
    if not pr_number:
        return {"ok": True, "skipped": "no_pr_number"}

    if action == "closed":
        next_state = "merged" if pr.get("merged") else "closed"
        updated = append_autofix_pr_state_by_number(
            db,
            project.id,
            int(pr_number),
            next_status=next_state,
            commit=True,
        )
        return {"ok": True, "action": action, "pr_number": int(pr_number), "next_state": next_state, "updated": updated}

    return {"ok": True, "ignored_action": action, "pr_number": int(pr_number)}


def handle_github_issue_comment_event(
    db: Session,
    *,
    payload: dict[str, Any],
    project: ProjectView,
) -> dict[str, Any]:
    """Respond to `/veritas fix` and `/veritas status` slash commands on Pull Requests."""
    if (payload.get("action") or "").lower() != "created":
        return {"ok": True, "skipped": "not_created"}

    issue = payload.get("issue") or {}
    if not issue.get("pull_request"):
        return {"ok": True, "skipped": "not_a_pr"}

    comment = payload.get("comment") or {}
    body = (comment.get("body") or "").strip()
    lower = body.lower()
    is_fix = any(cmd in lower for cmd in ("/veritas fix", "@veritas-autofix fix", "/autofix"))
    is_status = any(cmd in lower for cmd in ("/veritas status", "@veritas-autofix status"))
    if not (is_fix or is_status):
        return {"ok": True, "skipped": "no_bot_command"}

    assoc = str(comment.get("author_association") or "").upper()
    if assoc not in _ALLOWED_PR_COMMAND_ASSOC:
        return {"ok": True, "skipped": "unauthorized_commenter", "author_association": assoc}

    policy = get_project_autofix_policy(db, project.id)
    if not policy.pr_commands_enabled:
        return {"ok": True, "skipped": "pr_commands_disabled"}

    pr_number = int(issue.get("number"))
    owner_user = github_svc.resolve_repo_owner_user(db, None, project)
    if not owner_user:
        return {"ok": True, "skipped": "owner_not_found"}

    recent_scans = [
        s
        for s in list_scans(db, project_id=project.id, limit=10)
        if s.status == "completed"
        or (s.status == "failed" and (s.error_message or "").startswith("Severity policy failed"))
    ]
    if not recent_scans:
        github_svc.post_pr_comment(
            db,
            owner_user,
            full_name=project.github_repo_full_name or "",
            pr_number=pr_number,
            body="No completed VERITAS scans exist yet for this repository. Run a scan first before invoking `/veritas fix`.",
        )
        return {"ok": True, "command": "status" if is_status else "fix", "skipped": "no_completed_scan"}

    latest_scan = recent_scans[0]
    if is_status:
        by_sev = (latest_scan.summary or {}).get("by_severity") or {}
        comment_body = (
            f"### VERITAS Security Status (`{latest_scan.ref or project.github_default_branch or 'main'}`)\n\n"
            f"- **Latest Scan:** `{latest_scan.id[:8]}` (`{latest_scan.status}`)\n"
            f"- **Severity Breakdown:** Critical `{by_sev.get('critical', 0)}` · High `{by_sev.get('high', 0)}` · "
            f"Medium `{by_sev.get('medium', 0)}` · Low `{by_sev.get('low', 0)}`\n"
            f"- Run `/veritas fix` to generate remediation Pull Requests via `{github_svc.github_app_status()['bot_name']}`."
        )
        github_svc.post_pr_comment(
            db,
            owner_user,
            full_name=project.github_repo_full_name or "",
            pr_number=pr_number,
            body=comment_body,
        )
        return {"ok": True, "command": "status", "scan_id": latest_scan.id}

    res = run_autofix_for_scan(
        db,
        owner_user,
        latest_scan,
        project,
        trigger_source="pr_command",
    )
    opened_lines = [
        f"- [{j['pr_url'] or j['branch_name']}]({j['pr_url']}) — `{j['target_file'] or 'patch'}` ({j['patch_count']} finding(s))"
        for j in res["jobs"]
        if j["status"] in {"opened", "reused"} and j.get("pr_url")
    ]
    reply = (
        f"### `{github_svc.github_app_status()['bot_name']}` Remediation Run\n\n"
        f"- **Scan:** `{latest_scan.id[:8]}` · **Opened:** {res['prs_opened']} · **Reused:** {res['prs_reused']} · **Findings Patched:** {res['patched_findings_count']}\n\n"
        + ("\n".join(opened_lines) if opened_lines else "No eligible unpatched findings met the current AutoFix severity threshold.")
    )
    github_svc.post_pr_comment(
        db,
        owner_user,
        full_name=project.github_repo_full_name or "",
        pr_number=pr_number,
        body=reply,
    )
    return {"ok": True, "command": "fix", "autofix": res}
