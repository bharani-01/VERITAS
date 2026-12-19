from __future__ import annotations

import json
import logging
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from queue import Empty, Queue

logger = logging.getLogger(__name__)

from typing import Any

from app.core import database as db
from app.core.logging import log_action
from app.core.time import ensure_utc, utcnow
from app.services.ai_report import generate_final_report
from app.services.compliance import compute_finding_sla
from app.services.correlator import correlate_findings
from app.services.engines.dast_probe import run_dast_probe
from app.services.engines.trivy_sbom import run_trivy_sbom
from app.services.store_identity import get_user_by_id
from app.services.store_projects import get_project
from app.services.store_scans import (
    append_scan_commit_context,
    append_scan_state,
    create_finding_occurrence,
    get_scan,
    list_scans,
    list_suppressions,
    supersede_scan_findings,
    upsert_scan_progress,
)
from app.services.threat_intel import enrich_findings_with_intel
from app.services.ws_hub import workspace_broadcaster

from app.services.engines import (
    ALL_ENGINES,
    DEFAULT_ENGINES,
    merge_path_excludes,
    run_actionlint,
    run_bandit,
    run_checkov,
    run_detect_secrets,
    run_gitleaks,
    run_hadolint,
    run_kube_linter,
    run_njsscan,
    run_osv,
    run_pip_audit,
    run_semgrep,
    run_shellcheck,
    run_tflint,
    run_trivy,
    run_trufflehog,
    run_zizmor,
)
from app.services.engines.normalize import public_repo_path
from app.services.scan_clone import (
    CloneError,
    cleanup_workdir,
    clone_project_repo,
    list_changed_files,
    prepare_workdir,
    purge_all_scan_workdirs,
)

_queue: Queue[str] = Queue()
_worker_started = False
_lock = threading.Lock()


def estimate_eta_seconds(
    *,
    security_level: str,
    scan_mode: str,
    has_github: bool,
    engines: list[str] | None = None,
) -> int:
    """Initial wall-clock guess (seconds). Conservative — real ETA is refined from progress."""
    allowed = set(ALL_ENGINES)
    chosen = [e for e in (engines or list(DEFAULT_ENGINES)) if e in allowed]
    if not chosen:
        chosen = list(DEFAULT_ENGINES)
    total = 25 if has_github else 8  # clone / setup
    costs = {
        "gitleaks": 50,
        "osv": 45,
        "semgrep": 150,
        "trufflehog": 90,
        "trivy": 120,
        "bandit": 60,
        "detect_secrets": 55,
        "pip_audit": 40,
        "checkov": 100,
        "njsscan": 70,
        "hadolint": 25,
        "shellcheck": 30,
        "zizmor": 20,
        "actionlint": 15,
        "kube_linter": 25,
        "tflint": 25,
    }
    max_single = max((costs.get(engine, 60) for engine in chosen), default=60)
    sum_cost = sum(costs.get(engine, 60) for engine in chosen)
    parallel_engines = max(max_single, int(sum_cost / 2.4))
    level = {"basic": 0.75, "standard": 1.0, "strict": 1.35}.get((security_level or "standard").lower(), 1.0)
    ai = 25 if (scan_mode or "") == "rules_plus_ai" else 0
    return max(25, int(total * 0.1 + parallel_engines * level + ai))


def _initial_eta(scan: Any) -> int:
    prev = _read_progress(scan)
    raw = prev.get("eta_initial_seconds")
    try:
        if raw is not None:
            return max(30, int(raw))
    except (TypeError, ValueError):
        pass
    try:
        return max(30, int(scan.eta_seconds or 180))
    except (TypeError, ValueError):
        return 180


def _remaining_eta(scan: Any, percent: int) -> int:
    """
    Live ETA from elapsed wall time + percent complete.
    Avoids the old bug of repeatedly dividing a shrinking eta_seconds into ~5–9s.
    """
    pct = max(1, min(99, int(percent or 1)))
    initial = _initial_eta(scan)
    if not scan.started_at:
        return initial
    try:
        elapsed = max(1, int((utcnow() - ensure_utc(scan.started_at)).total_seconds()))
    except Exception:
        return max(15, initial // 2)

    if pct <= 8:
        return max(20, initial - elapsed)

    extrapolated_total = int(elapsed * 100 / pct)
    if pct < 30:
        blended = int(0.5 * extrapolated_total + 0.5 * max(initial, elapsed + 30))
    elif pct < 70:
        blended = int(0.75 * extrapolated_total + 0.25 * max(initial, elapsed + 20))
    else:
        blended = max(extrapolated_total, elapsed + 10)
    remaining = blended - elapsed
    # Cap so a stuck early percent cannot claim hours forever
    return max(8, min(remaining, 60 * 45))


PHASE_LABELS = {
    "queued": "Getting ready…",
    "cloning": "Pulling your repository…",
    "secrets": "Looking for exposed secrets…",
    "secrets_deep": "Deep secret hunt…",
    "secrets_entropy": "Entropy secret scan…",
    "sca": "Checking dependencies…",
    "sca_python": "Auditing Python packages…",
    "sca_deep": "Deep dependency & config check…",
    "iac": "Checking infrastructure as code…",
    "semgrep": "Reading through the code…",
    "bandit": "Python security pass…",
    "nodejs": "Node.js security pass…",
    "docker": "Dockerfile review…",
    "shell": "Shell script review…",
    "cicd": "Auditing CI/CD workflows…",
    "kube": "Auditing Kubernetes manifests…",
    "terraform": "Auditing Terraform modules…",
    "dast": "Probing live web application…",
    "correlate": "Correlating signals & threat intel…",
    "reporting": "Writing the security report…",
    "completed": "Done",
    "failed": "Something went wrong",
    "cancelled": "Cancelled",
}

PIPELINE_STAGES: list[tuple[str, str]] = [
    ("clone", "Repository Sync"),
    ("secrets", "Secrets & Credentials"),
    ("sca", "Dependencies & CVEs"),
    ("sast", "Static Code Analysis"),
    ("iac", "IaC, Containers & CI/CD"),
    ("sbom", "SBOM & Licenses"),
    ("dast", "Live Web Probe"),
    ("correlate", "Threat Intel & Correlation"),
    ("reporting", "Report & AI Summary"),
]

_ENGINE_STAGE_MAP: dict[str, str] = {
    "gitleaks": "secrets",
    "trufflehog": "secrets",
    "detect_secrets": "secrets",
    "osv": "sca",
    "pip_audit": "sca",
    "trivy": "sca",
    "semgrep": "sast",
    "bandit": "sast",
    "njsscan": "sast",
    "checkov": "iac",
    "hadolint": "iac",
    "shellcheck": "iac",
    "zizmor": "iac",
    "actionlint": "iac",
    "kube_linter": "iac",
    "tflint": "iac",
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _parse_options(scan: Any) -> dict:
    raw = getattr(scan, "options_json", None)
    default = {
        "engines": list(DEFAULT_ENGINES),
        "path_excludes": [],
        "fail_severity": "off",
    }
    if not raw:
        return default
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return default
        allowed = set(ALL_ENGINES)
        engines = [e for e in (data.get("engines") or default["engines"]) if e in allowed]
        if not engines:
            engines = default["engines"]
        return {
            "engines": engines,
            "path_excludes": list(data.get("path_excludes") or [])[:40],
            "fail_severity": (data.get("fail_severity") or "off"),
        }
    except json.JSONDecodeError:
        return default


def _countermeasures_for(nf, family: str, severity: str) -> list[dict]:
    steps = None
    if isinstance(nf.raw, dict):
        raw_steps = nf.raw.get("ai_fix_steps")
        if isinstance(raw_steps, list) and raw_steps:
            steps = [str(s) for s in raw_steps]
    if steps:
        return [{"title": "AI recommended fix", "steps": steps, "severity": severity}]
    return _playbook_for(family, severity)


class ScanCancelled(Exception):
    pass


def _read_progress(scan: Any) -> dict:
    if isinstance(getattr(scan, "progress", None), dict):
        return dict(scan.progress)
    if not scan.progress_json:
        return {}
    try:
        data = json.loads(scan.progress_json)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def _set_progress(
    session,
    scan: Any,
    *,
    phase: str,
    percent: int,
    eta_remaining: int | None = None,
    log: str | None = None,
    clear_logs: bool = False,
) -> None:
    prev = _read_progress(scan)
    logs = [] if clear_logs else list(prev.get("logs") or [])
    if log:
        logs.append({"t": utcnow().isoformat(), "msg": log[:240]})
    logs = logs[-100:]
    pct = max(0, min(100, int(percent)))
    initial = prev.get("eta_initial_seconds")
    if initial is None:
        try:
            initial = int(scan.eta_seconds or 180)
        except (TypeError, ValueError):
            initial = 180
    if eta_remaining is None and pct < 100:
        eta_remaining = _remaining_eta(scan, pct)
    if pct >= 100:
        eta_remaining = 0
    progress_dict = {
        "phase": phase,
        "label": PHASE_LABELS.get(phase, "Working…"),
        "percent": pct,
        "eta_remaining_seconds": eta_remaining,
        "eta_initial_seconds": int(initial),
        "logs": logs,
        "findings_so_far": int(prev.get("findings_so_far") or 0),
        "steps": list(prev.get("steps") or []),
    }
    upsert_scan_progress(session, scan.id, progress_dict, commit=True)
    scan.progress = progress_dict
    if eta_remaining is not None:
        scan.eta_seconds = eta_remaining
    workspace_broadcaster.broadcast_scan(session, scan)


def _init_pipeline_steps(session, scan: Any) -> None:
    prev = _read_progress(scan)
    steps = [
        {
            "id": stage_id,
            "label": label,
            "status": "pending",
            "findings_count": 0,
            "by_severity": {},
            "recent_findings": [],
            "detail": "",
            "updated_at": utcnow().isoformat(),
        }
        for stage_id, label in PIPELINE_STAGES
    ]
    prev["steps"] = steps
    prev["logs"] = list(prev.get("logs") or [])
    if "eta_initial_seconds" not in prev:
        prev["eta_initial_seconds"] = _initial_eta(scan)
    upsert_scan_progress(session, scan.id, prev, commit=True)
    scan.progress = prev
    workspace_broadcaster.broadcast_scan(session, scan)


def _update_pipeline_step(
    session,
    scan: Any,
    step_id: str,
    *,
    status: str | None = None,
    detail: str | None = None,
    findings: list | None = None,
    replace_counts: bool = False,
    repo_root: str | None = None,
) -> None:
    prev = _read_progress(scan)
    steps = [dict(s) for s in (prev.get("steps") or [])]
    if not steps:
        steps = [
            {
                "id": sid,
                "label": label,
                "status": "pending",
                "findings_count": 0,
                "by_severity": {},
                "recent_findings": [],
                "detail": "",
                "updated_at": utcnow().isoformat(),
            }
            for sid, label in PIPELINE_STAGES
        ]
    target = next((s for s in steps if s.get("id") == step_id), None)
    if target is None:
        return
    if status is not None:
        target["status"] = status
    if detail is not None:
        target["detail"] = detail[:200]
    if findings:
        sev_map = {} if replace_counts else dict(target.get("by_severity") or {})
        recent = [] if replace_counts else list(target.get("recent_findings") or [])
        for nf in findings:
            sev = (getattr(nf, "severity", None) or "info").lower()
            sev_map[sev] = int(sev_map.get(sev, 0)) + 1
            if len(recent) < 8:
                fpath = getattr(nf, "file_path", None)
                if fpath and repo_root:
                    fpath = public_repo_path(fpath, repo_root=repo_root)
                loc = fpath or ""
                if loc and getattr(nf, "line_start", None):
                    loc = f"{loc}:{nf.line_start}"
                recent.append(
                    {
                        "title": (getattr(nf, "title", None) or "Issue")[:140],
                        "severity": sev,
                        "location": loc,
                    }
                )
        target["by_severity"] = sev_map
        target["recent_findings"] = recent[:8]
        target["findings_count"] = (
            len(findings) if replace_counts else int(target.get("findings_count") or 0) + len(findings)
        )
    target["updated_at"] = utcnow().isoformat()
    prev["steps"] = steps
    upsert_scan_progress(session, scan.id, prev, commit=True)
    scan.progress = prev
    workspace_broadcaster.broadcast_scan(session, scan)


def _bump_findings_so_far(session, scan: Any, count: int) -> None:
    prev = _read_progress(scan)
    total = int(prev.get("findings_so_far") or 0) + max(0, count)
    prev["findings_so_far"] = total
    prev["logs"] = list(prev.get("logs") or [])
    if "eta_initial_seconds" not in prev:
        prev["eta_initial_seconds"] = _initial_eta(scan)
    upsert_scan_progress(session, scan.id, prev, commit=True)
    scan.progress = prev
    workspace_broadcaster.broadcast_scan(session, scan)


def _log_engine_results(
    session,
    scan: Any,
    *,
    phase: str,
    percent: int,
    eta_remaining: int | None = None,
    started_msg: str,
    empty_msg: str,
    found_msg: str,
    findings: list,
) -> None:
    _set_progress(session, scan, phase=phase, percent=percent, eta_remaining=eta_remaining, log=started_msg)
    n = len(findings)
    if n == 0:
        _set_progress(session, scan, phase=phase, percent=percent, eta_remaining=eta_remaining, log=empty_msg)
        return
    _set_progress(
        session,
        scan,
        phase=phase,
        percent=percent,
        eta_remaining=eta_remaining,
        log=found_msg.format(n=n),
    )
    _bump_findings_so_far(session, scan, n)
    for nf in findings[:8]:
        loc = ""
        if getattr(nf, "file_path", None):
            loc = f" · {nf.file_path}"
            if getattr(nf, "line_start", None):
                loc += f":{nf.line_start}"
        sev = (getattr(nf, "severity", None) or "info").lower()
        title = (getattr(nf, "title", None) or "Issue")[:120]
        _set_progress(
            session,
            scan,
            phase=phase,
            percent=percent,
            eta_remaining=eta_remaining,
            log=f"[{sev}] {title}{loc}",
        )


def _check_cancel(session, scan: Any) -> None:
    fresh = get_scan(session, scan.id)
    if fresh and fresh.cancel_requested:
        raise ScanCancelled()


def _playbook_for(family: str, severity: str) -> list[dict]:
    tips = {
        "sqli": ["Use parameterized queries / ORM bind parameters.", "Never concatenate user input into SQL."],
        "xss": ["Encode output for HTML context.", "Prefer framework auto-escaping; sanitize rich text carefully."],
        "csrf": ["Require anti-CSRF tokens on state-changing requests.", "Set SameSite=Lax/Strict on session cookies."],
        "secret": ["Rotate the exposed credential immediately.", "Remove secrets from git history; use a secret manager."],
        "sca": ["Upgrade the vulnerable dependency.", "Review advisories and apply patches or replacements."],
        "license": ["Replace the restricted copyleft dependency with a permissive alternative (MIT/Apache-2.0/BSD) or obtain legal review."],
        "other": ["Review the rule guidance and apply the least-privilege secure alternative."],
    }
    return [{"title": "Recommended countermeasure", "steps": tips.get(family, tips["other"]), "severity": severity}]


def _notify(session, scan: Any, project: Any, user: Any, summary: dict) -> None:
    try:
        from app.services.notifications import notify_scan_finished_all

        notify_scan_finished_all(session, scan, project, user, summary)
    except Exception as exc:
        logger.debug("Scan finish notification fallback: %s", exc)


_EXPECTED_SKIP_MARKERS = (
    "disabled",
    "no requirements",
    "no dockerfile",
    "no shell",
    "no github actions",
    "no kubernetes",
    "no terraform",
    "no changed",
    "no repository",
    "manual target",
    "cancelled",
)

_MISSING_MARKERS = ("not found", "binary not found")


def _collect_ops_issues(
    engine_meta: list[dict] | None,
    *,
    scan_status: str | None = None,
    error_message: str | None = None,
) -> list[str]:
    """Build human-readable ops issues (missing tools / engine errors / scan failure)."""
    issues: list[str] = []
    status = (scan_status or "").lower()
    err_msg = (error_message or "").strip()
    # User severity gates are intentional — not ops infrastructure problems.
    if status == "failed" and err_msg and "severity policy failed" not in err_msg.lower():
        issues.append(f"scan failed: {err_msg[:400]}")
    for meta in engine_meta or []:
        if not isinstance(meta, dict):
            continue
        name = str(meta.get("engine") or "engine")
        skipped = meta.get("skipped")
        if isinstance(skipped, str) and skipped.strip():
            low = skipped.lower()
            if any(m in low for m in _EXPECTED_SKIP_MARKERS):
                pass
            elif any(m in low for m in _MISSING_MARKERS):
                issues.append(f"{name}: missing module — {skipped[:240]}")
            elif "error" in low or "failed" in low:
                issues.append(f"{name}: skipped — {skipped[:240]}")
        err = meta.get("error")
        if err:
            issues.append(f"{name}: error — {str(err)[:240]}")
    # Dedupe while preserving order
    seen: set[str] = set()
    out: list[str] = []
    for item in issues:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _log_scan_outcome(
    scan: Scan,
    project: Project,
    user: User | None,
    *,
    findings: int | None = None,
    open_count: int | None = None,
    max_risk: float | None = None,
) -> None:
    extra: dict[str, Any] = {"scan_id": scan.id, "project_id": project.id}
    if findings is not None:
        extra["findings"] = findings
    if open_count is not None:
        extra["open"] = open_count
    if max_risk is not None:
        extra["max_risk"] = max_risk
    if scan.commit_short:
        extra["commit"] = scan.commit_short
    log_action(
        "SCAN",
        f"scan_{scan.status}",
        actor=user.email if user else None,
        target=project.name,
        status=scan.status,
        extra=extra,
        detail=scan.error_message,
    )


def _alert_ops(
    session,
    scan: Scan,
    project: Project,
    user: User | None,
    engine_meta: list[dict] | None = None,
) -> None:
    """Email ops inbox when engines are missing or the scan failed on the app side."""
    try:
        from app.services.email import send_ops_scan_alert

        issues = _collect_ops_issues(
            engine_meta,
            scan_status=scan.status,
            error_message=scan.error_message,
        )
        if not issues:
            return
        project_owner = session.get(User, project.owner_user_id) if getattr(project, "owner_user_id", None) else None
        real_owner_email = project_owner.email if project_owner else (user.email if user else None)
        actor_email = user.email if user else None
        send_ops_scan_alert(
            session,
            project_name=project.name,
            project_id=project.id,
            scan_id=scan.id,
            status=scan.status or "unknown",
            owner_email=real_owner_email,
            triggered_by=actor_email,
            issues=issues,
        )
        session.commit()
    except Exception as exc:
        logger.debug("Ops alert dispatch skipped: %s", exc)
        try:
            session.rollback()
        except Exception as rb_exc:
            logger.debug("Session rollback skipped after ops alert error: %s", rb_exc)


def run_scan_job(scan_id: str) -> None:
    workdir: Path | None = None
    try:
        with db.SessionLocal() as session:
            scan = get_scan(session, scan_id)
            if not scan:
                return
            project = get_project(session, scan.project_id)
            user = get_user_by_id(session, scan.created_by_user_id)
            if not project or not user:
                append_scan_state(
                    session,
                    scan.id,
                    status="failed",
                    error_message="Missing project or user.",
                    finished_at=utcnow(),
                    eta_seconds=0,
                    reason="missing_project_or_user",
                    commit=True,
                )
                return

            if scan.cancel_requested:
                scan = (
                    append_scan_state(
                        session,
                        scan.id,
                        status="cancelled",
                        finished_at=utcnow(),
                        eta_seconds=0,
                        reason="cancelled_before_start",
                        commit=True,
                    )
                    or scan
                )
                _set_progress(
                    session,
                    scan,
                    phase="cancelled",
                    percent=100,
                    eta_remaining=0,
                    log="Scan cancelled",
                )
                return

            scan = (
                append_scan_state(
                    session,
                    scan.id,
                    status="running",
                    started_at=utcnow(),
                    clear_error=True,
                    reason="scan_running",
                    commit=True,
                )
                or scan
            )
            log_action(
                "SCAN",
                "scan_started",
                actor=user.email,
                target=project.name,
                extra={
                    "scan_id": scan.id,
                    "project_id": project.id,
                    "source": scan.source,
                    "mode": scan.scan_mode,
                    "scope": scan.scan_scope or "full",
                    "level": scan.security_level,
                },
            )

            engine_meta: list[dict] = []
            findings_out: list = []
            try:
                _init_pipeline_steps(session, scan)
                _update_pipeline_step(session, scan, "clone", status="running", detail="Preparing workspace…")
                _set_progress(
                    session,
                    scan,
                    phase="cloning",
                    percent=5,
                    log="Pulling your repository…",
                    clear_logs=False,
                )
                _check_cancel(session, scan)
                workdir = prepare_workdir(scan.id)
                repo_path: Path | None = None
                changed_paths: list[str] | None = None
                if scan.source in ("github_repo", "github_push") and project.github_repo_full_name:
                    repo_dir, git_meta = clone_project_repo(
                        session, user, project, workdir, ref=scan.ref, commit_sha=scan.commit_sha
                    )
                    repo_path = Path(repo_dir)
                    c_sha = git_meta.get("commit_sha") or scan.commit_sha
                    c_short = git_meta.get("commit_short") or (c_sha[:7] if c_sha else None) or scan.commit_short
                    c_msg = git_meta.get("commit_message") or scan.commit_message
                    c_auth = git_meta.get("commit_author") or scan.commit_author
                    c_hist = git_meta.get("history") if git_meta.get("history") else None
                    append_scan_commit_context(
                        session,
                        scan.id,
                        commit_sha=c_sha,
                        commit_short=c_short,
                        commit_message=c_msg,
                        commit_author=c_auth,
                        history=c_hist,
                        commit=True,
                    )
                    scan = get_scan(session, scan.id) or scan
                    short = scan.commit_short or (scan.commit_sha or "")[:7]
                    _set_progress(
                        session,
                        scan,
                        phase="cloning",
                        percent=12,
                        log=f"Repository ready{f' @ {short}' if short else ''}",
                    )
                    _update_pipeline_step(
                        session,
                        scan,
                        "clone",
                        status="completed",
                        detail=f"Checked out{f' @ {short}' if short else ' repository'}",
                    )
                    if (scan.scan_scope or "full") == "changed":
                        base = project.github_default_branch or "main"
                        changed_paths = list_changed_files(repo_path, base_branch=base)
                        engine_meta.append({"engine": "diff", "changed_files": len(changed_paths), "base": base})
                        _set_progress(
                            session,
                            scan,
                            phase="cloning",
                            percent=15,
                            log=f"Scoped to {len(changed_paths)} changed file(s) vs {base}",
                        )
                else:
                    engine_meta.append({"engine": "clone", "skipped": "manual target — no GitHub clone"})
                    repo_path = None
                    _set_progress(
                        session,
                        scan,
                        phase="cloning",
                        percent=15,
                        log="No GitHub workspace — engines will be skipped",
                    )
                    _update_pipeline_step(
                        session,
                        scan,
                        "clone",
                        status="skipped",
                        detail="Manual URL / non-Git target",
                    )

                _check_cancel(session, scan)
                options = _parse_options(scan)
                enabled = set(options["engines"])
                excludes = merge_path_excludes(options["path_excludes"])

                if repo_path:
                    # Ordered pipeline. Percents are coarse milestones; live ETA uses elapsed/%.
                    engine_steps: list[tuple] = [
                        (
                            "gitleaks",
                            "secrets",
                            16,
                            20,
                            "Looking for exposed secrets…",
                            lambda: run_gitleaks(repo_path),
                            "Secret scan finished",
                            "No exposed secrets found",
                            "Found {n} potential secret exposure(s)",
                        ),
                        (
                            "trufflehog",
                            "secrets_deep",
                            22,
                            26,
                            "Deep secret hunt…",
                            lambda: run_trufflehog(repo_path),
                            "Deep secret scan finished",
                            "No additional secrets found",
                            "Found {n} deep secret finding(s)",
                        ),
                        (
                            "detect_secrets",
                            "secrets_entropy",
                            28,
                            32,
                            "Entropy secret scan…",
                            lambda: run_detect_secrets(repo_path, excludes=excludes),
                            "Entropy secret scan finished",
                            "No entropy secrets found",
                            "Found {n} entropy secret finding(s)",
                        ),
                        (
                            "osv",
                            "sca",
                            34,
                            38,
                            "Checking dependencies…",
                            lambda: run_osv(repo_path),
                            "Dependency check finished",
                            "No known vulnerable dependencies found",
                            "Found {n} dependency issue(s)",
                        ),
                        (
                            "pip_audit",
                            "sca_python",
                            40,
                            44,
                            "Auditing Python packages…",
                            lambda: run_pip_audit(repo_path),
                            "Python package audit finished",
                            "No Python package issues found",
                            "Found {n} Python package issue(s)",
                        ),
                        (
                            "trivy",
                            "sca_deep",
                            46,
                            50,
                            "Deep dependency & config check…",
                            lambda: run_trivy(repo_path),
                            "Deep SCA finished",
                            "No deep dependency issues found",
                            "Found {n} deep dependency issue(s)",
                        ),
                        (
                            "checkov",
                            "iac",
                            52,
                            56,
                            "Checking infrastructure as code…",
                            lambda: run_checkov(repo_path),
                            "IaC check finished",
                            "No IaC issues found",
                            "Found {n} IaC issue(s)",
                        ),
                        (
                            "semgrep",
                            "semgrep",
                            58,
                            66,
                            "Reading through the code…",
                            lambda: run_semgrep(
                                repo_path,
                                security_level=scan.security_level,
                                include_paths=changed_paths,
                                excludes=excludes,
                            ),
                            "Code analysis finished",
                            "No code issues found in this pass",
                            "Found {n} code issue(s)",
                        ),
                        (
                            "bandit",
                            "bandit",
                            68,
                            72,
                            "Python security pass…",
                            lambda: run_bandit(repo_path, excludes=excludes),
                            "Python security pass finished",
                            "No Python security issues found",
                            "Found {n} Python security issue(s)",
                        ),
                        (
                            "njsscan",
                            "nodejs",
                            74,
                            76,
                            "Node.js security pass…",
                            lambda: run_njsscan(repo_path),
                            "Node.js security pass finished",
                            "No Node.js issues found",
                            "Found {n} Node.js issue(s)",
                        ),
                        (
                            "hadolint",
                            "docker",
                            77,
                            78,
                            "Dockerfile review…",
                            lambda: run_hadolint(repo_path),
                            "Dockerfile review finished",
                            "No Dockerfile issues found",
                            "Found {n} Dockerfile issue(s)",
                        ),
                        (
                            "shellcheck",
                            "shell",
                            79,
                            80,
                            "Shell script review…",
                            lambda: run_shellcheck(repo_path),
                            "Shell review finished",
                            "No shell issues found",
                            "Found {n} shell issue(s)",
                        ),
                        (
                            "zizmor",
                            "cicd",
                            80,
                            81,
                            "Auditing GitHub Actions supply chain…",
                            lambda: run_zizmor(
                                repo_path,
                                security_level=scan.security_level,
                                excludes=excludes,
                            ),
                            "CI/CD workflow audit finished",
                            "No GitHub Actions issues found",
                            "Found {n} CI/CD workflow issue(s)",
                        ),
                        (
                            "actionlint",
                            "cicd",
                            81,
                            82,
                            "Linting GitHub Actions workflows…",
                            lambda: run_actionlint(repo_path, excludes=excludes),
                            "Workflow lint finished",
                            "No workflow syntax or injection issues found",
                            "Found {n} workflow issue(s)",
                        ),
                        (
                            "kube_linter",
                            "kube",
                            82,
                            83,
                            "Checking Kubernetes security policies…",
                            lambda: run_kube_linter(repo_path, excludes=excludes),
                            "Kubernetes check finished",
                            "No Kubernetes issues found",
                            "Found {n} Kubernetes issue(s)",
                        ),
                        (
                            "tflint",
                            "terraform",
                            83,
                            84,
                            "Auditing Terraform configuration…",
                            lambda: run_tflint(repo_path, excludes=excludes),
                            "Terraform check finished",
                            "No Terraform issues found",
                            "Found {n} Terraform issue(s)",
                        ),
                    ]

                    # Run longest-pole scanners first in a bounded 3-worker pool for speed without OOM.
                    heavy_priority = {
                        "semgrep": 0,
                        "njsscan": 1,
                        "gitleaks": 2,
                        "trufflehog": 3,
                        "detect_secrets": 4,
                        "trivy": 5,
                        "osv": 6,
                        "bandit": 7,
                        "checkov": 8,
                        "pip_audit": 9,
                        "hadolint": 10,
                        "shellcheck": 11,
                        "zizmor": 12,
                        "actionlint": 13,
                        "kube_linter": 14,
                        "tflint": 15,
                    }
                    active_steps = []
                    meta_slots: dict[str, dict] = {}
                    for step in engine_steps:
                        eng_name = step[0]
                        if eng_name not in enabled:
                            meta_slots[eng_name] = {"engine": eng_name, "skipped": "disabled"}
                        else:
                            active_steps.append(step)

                    if active_steps:
                        stage_remaining: Counter[str] = Counter()
                        stage_findings_total: Counter[str] = Counter()
                        for s in active_steps:
                            sid = _ENGINE_STAGE_MAP.get(s[0], "sast")
                            stage_remaining[sid] += 1
                        for sid in ("secrets", "sca", "sast", "iac"):
                            if stage_remaining[sid] > 0:
                                _update_pipeline_step(
                                    session,
                                    scan,
                                    sid,
                                    status="running",
                                    detail=f"Analyzing ({stage_remaining[sid]} check{'s' if stage_remaining[sid] != 1 else ''})…",
                                )
                            else:
                                _update_pipeline_step(session, scan, sid, status="skipped", detail="Disabled in options")
                        _set_progress(
                            session,
                            scan,
                            phase=active_steps[0][1],
                            percent=18,
                            log=f"Running {len(active_steps)} security analysis module(s) in parallel…",
                        )
                        scheduled = sorted(active_steps, key=lambda s: heavy_priority.get(s[0], 99))
                        done_count = 0
                        pool = ThreadPoolExecutor(max_workers=min(3, len(scheduled)))
                        try:
                            future_map = {pool.submit(step[5]): step for step in scheduled}
                            for fut in as_completed(future_map):
                                step = future_map[fut]
                                eng_name, phase, _ps, _pe, _slog, _runner, started_msg, empty_msg, found_msg = step
                                _check_cancel(session, scan)
                                try:
                                    e_findings, e_meta = fut.result()
                                except Exception as exc:
                                    e_findings, e_meta = [], {"engine": eng_name, "error": str(exc)[:300]}
                                meta_slots[eng_name] = e_meta
                                findings_out.extend(e_findings)
                                done_count += 1
                                pct_now = 18 + int(64 * done_count / len(scheduled))
                                sid = _ENGINE_STAGE_MAP.get(eng_name, "sast")
                                stage_remaining[sid] -= 1
                                stage_findings_total[sid] += len(e_findings)
                                next_stage_status = "completed" if stage_remaining[sid] <= 0 else "running"
                                stage_detail = (
                                    f"Found {stage_findings_total[sid]} issue(s)"
                                    if stage_findings_total[sid] > 0
                                    else ("Clean pass" if next_stage_status == "completed" else started_msg)
                                )
                                _update_pipeline_step(
                                    session,
                                    scan,
                                    sid,
                                    status=next_stage_status,
                                    detail=stage_detail,
                                    findings=e_findings,
                                    repo_root=str(repo_path),
                                )
                                _log_engine_results(
                                    session,
                                    scan,
                                    phase=phase,
                                    percent=pct_now,
                                    started_msg=started_msg,
                                    empty_msg=empty_msg,
                                    found_msg=found_msg,
                                    findings=e_findings,
                                )
                        except ScanCancelled:
                            pool.shutdown(wait=False, cancel_futures=True)
                            raise
                        finally:
                            pool.shutdown(wait=False)

                    for step in engine_steps:
                        if step[0] in meta_slots:
                            engine_meta.append(meta_slots[step[0]])

                    # Phase 6A Step 1: Generate CycloneDX 1.5 SBOM & License Governance
                    _update_pipeline_step(session, scan, "sbom", status="running", detail="Cataloging packages & licenses…")
                    sbom_res, sbom_meta = run_trivy_sbom(
                        session,
                        scan_id=scan.id,
                        project_id=project.id,
                        workdir=repo_path,
                    )
                    engine_meta.append(sbom_meta)
                    findings_out.extend(sbom_res.findings)
                    _update_pipeline_step(
                        session,
                        scan,
                        "sbom",
                        status="completed",
                        detail=f"Found {len(sbom_res.findings)} license/package issue(s)" if sbom_res.findings else "SBOM indexed cleanly",
                        findings=sbom_res.findings,
                        repo_root=str(repo_path),
                    )

                    root = str(repo_path)
                    for nf in findings_out:
                        nf.file_path = public_repo_path(nf.file_path, repo_root=root)
                else:
                    for sid in ("secrets", "sca", "sast", "iac", "sbom"):
                        _update_pipeline_step(session, scan, sid, status="skipped", detail="No source repository cloned")
                    for name in ALL_ENGINES:
                        engine_meta.append({"engine": name, "skipped": "no repository workspace"})
                    _, sbom_meta = run_trivy_sbom(
                        session,
                        scan_id=scan.id,
                        project_id=project.id,
                        workdir=None,
                    )
                    engine_meta.append(sbom_meta)

                cleanup_workdir(workdir)
                workdir = None

                # Phase 6C: Live Web Application URL DAST Probe
                candidate_dast_url: str | None = None
                target_str = (scan.target or "").strip()
                base_url_str = (project.base_url or "").strip()
                if target_str.startswith(("http://", "https://")) and "github.com/" not in target_str.lower():
                    candidate_dast_url = target_str
                elif base_url_str.startswith(("http://", "https://")):
                    candidate_dast_url = base_url_str

                if candidate_dast_url and options.get("dast", True) is not False:
                    _check_cancel(session, scan)
                    _update_pipeline_step(session, scan, "dast", status="running", detail=f"Probing {candidate_dast_url}…")
                    _set_progress(
                        session,
                        scan,
                        phase="dast",
                        percent=84,
                        log=f"Probing live web application ({candidate_dast_url})…",
                    )
                    dast_findings, dast_meta = run_dast_probe(
                        candidate_dast_url,
                        security_level=scan.security_level,
                    )
                    findings_out.extend(dast_findings)
                    engine_meta.append(dast_meta)
                    _update_pipeline_step(
                        session,
                        scan,
                        "dast",
                        status="completed",
                        detail=f"Found {len(dast_findings)} web exposure(s)" if dast_findings else "No live endpoint exposures",
                        findings=dast_findings,
                    )
                else:
                    _update_pipeline_step(session, scan, "dast", status="skipped", detail="No live target URL set")

                from app.services.projects import expire_stale_suppressions

                expire_stale_suppressions(session, project.id)
                suppressed = {
                    s.fingerprint
                    for s in list_suppressions(session, project.id, status_filter="approved")
                    if s.fingerprint
                }

                # Phase 6A Step 2: Cross-Engine Canonical Correlation & Deduplication
                _update_pipeline_step(session, scan, "correlate", status="running", detail="Deduplicating & scoring threat intel…")
                _set_progress(session, scan, phase="correlate", percent=88, log="Correlating & enriching threat intel…")
                corr_result = correlate_findings(findings_out, suppressed_fingerprints=suppressed)
                raw_findings_count = corr_result.raw_findings_count
                findings_out = corr_result.findings

                # Phase 6A Step 3: Offline CISA KEV + FIRST EPSS Enrichment & Priority Sorting
                findings_out = enrich_findings_with_intel(session, findings_out)
                kev_count = sum(1 for nf in findings_out if (nf.raw or {}).get("is_kev"))
                _update_pipeline_step(
                    session,
                    scan,
                    "correlate",
                    status="completed",
                    detail=f"{raw_findings_count} raw -> {len(findings_out)} canonical ({kev_count} KEV)",
                    findings=findings_out,
                    replace_counts=True,
                )
                _update_pipeline_step(session, scan, "reporting", status="running", detail="Finalizing report & findings…")
                intel_summary = {
                    "headline": (
                        f"Correlated {raw_findings_count} raw tool hits into {len(findings_out)} unique findings; "
                        f"{kev_count} are in CISA KEV"
                    ),
                    "raw_findings_count": raw_findings_count,
                    "correlated_findings_count": len(findings_out),
                    "deduplicated_count": corr_result.deduplicated_count,
                    "kev_count": kev_count,
                }

                ai_status = "skipped"
                ai_report = None
                if scan.scan_mode == "rules_plus_ai":
                    _check_cancel(session, scan)
                    _set_progress(
                        session,
                        scan,
                        phase="reporting",
                        percent=90,
                        log="Writing the security report…",
                    )
                    _, ai_recipients = workspace_broadcaster.resolve_scan_recipients(session, scan)
                    ai_stream_id = f"scan-{scan.id}"
                    ai_seq = 0
                    last_logged_stage: str | None = None

                    def _on_scan_ai_event(ev: dict) -> None:
                        nonlocal ai_seq, last_logged_stage
                        kind = ev.get("event")
                        if kind not in {"status", "delta"}:
                            return
                        ai_seq += 1
                        ws_type = "ai_summary_status" if kind == "status" else "ai_summary_delta"
                        body = {k: v for k, v in ev.items() if k != "event"}
                        body["stream_id"] = ai_stream_id
                        body["seq"] = ai_seq
                        workspace_broadcaster.broadcast_ai_event_to_users(
                            ai_recipients,
                            event_type=ws_type,
                            project_id=scan.project_id,
                            scan_id=scan.id,
                            data=body,
                        )
                        if kind == "status":
                            detail = str(ev.get("detail") or "").strip()
                            stage = str(ev.get("stage") or "")
                            if detail and stage != last_logged_stage:
                                last_logged_stage = stage
                                pct = 92 if stage == "streaming" else 91
                                _set_progress(session, scan, phase="reporting", percent=pct, log=detail)

                    report_meta = generate_final_report(
                        findings_out,
                        project_name=project.name,
                        target=scan.target,
                        intel_summary=intel_summary,
                        on_event=_on_scan_ai_event,
                    )
                    ai_status = report_meta.get("status") or "ok"
                    ai_report = report_meta.get("report_markdown")
                    ai_seq += 1
                    workspace_broadcaster.broadcast_ai_event_to_users(
                        ai_recipients,
                        event_type="ai_summary_done",
                        project_id=scan.project_id,
                        scan_id=scan.id,
                        data={
                            "stream_id": ai_stream_id,
                            "seq": ai_seq,
                            "ai_status": ai_status,
                            "ai_report": ai_report,
                            "findings_in_report": report_meta.get("findings_in_report"),
                        },
                    )
                    engine_meta.append(
                        {
                            "engine": "veritas_ai_report",
                            "status": ai_status,
                            "findings_in_report": report_meta.get("findings_in_report"),
                        }
                    )
                    _set_progress(
                        session,
                        scan,
                        phase="reporting",
                        percent=93,
                        log="Report draft ready",
                    )

                _check_cancel(session, scan)
                _set_progress(
                    session,
                    scan,
                    phase="reporting",
                    percent=95,
                    log=f"Saving {len(findings_out)} finding(s)…",
                )
                supersede_scan_findings(session, scan.id, actor_user_id=user.id)
                session.commit()

                severity_counts: Counter[str] = Counter()
                family_counts: Counter[str] = Counter()
                suppressed_count = 0
                for nf in findings_out:
                    raw_meta = nf.raw if isinstance(nf.raw, dict) else {}
                    fp = str(raw_meta.get("canonical_fingerprint") or nf.fingerprint())
                    is_supp = bool(raw_meta.get("is_suppressed")) or (fp in suppressed)
                    status = "false_positive" if is_supp else "open"
                    if status == "false_positive":
                        suppressed_count += 1
                    severity_counts[nf.severity] += 1
                    family_counts[nf.vuln_family] += 1
                    ai_verdict = raw_meta.get("ai_verdict")
                    ai_rationale = raw_meta.get("ai_rationale")
                    matched_engines = raw_meta.get("matched_engines") or [nf.engine]
                    engine_count = int(raw_meta.get("engine_count") or len(matched_engines))
                    confidence_level = str(raw_meta.get("confidence_level") or "medium")
                    cve_id = raw_meta.get("cve_id")
                    epss_score = raw_meta.get("epss_score")
                    epss_percentile = raw_meta.get("epss_percentile")
                    is_kev = bool(raw_meta.get("is_kev", False))
                    kev_due_date = raw_meta.get("kev_due_date")
                    priority_score = float(
                        raw_meta.get("effective_priority_score")
                        or nf.risk_score(criticality=project.criticality)
                    )
                    sla_due_at, _ = compute_finding_sla(
                        project,
                        severity=nf.severity,
                        is_kev=is_kev,
                    )

                    create_finding_occurrence(
                        session,
                        scan_id=scan.id,
                        engine=nf.engine,
                        rule_id=nf.rule_id,
                        vuln_family=nf.vuln_family,
                        cwe=nf.cwe,
                        owasp_category=nf.owasp_category,
                        cve_id=cve_id,
                        matched_engines=matched_engines,
                        engine_count=engine_count,
                        confidence_level=confidence_level,
                        epss_score=epss_score,
                        epss_percentile=epss_percentile,
                        is_kev=is_kev,
                        kev_due_date=kev_due_date,
                        effective_priority_score=priority_score,
                        sla_due_at=sla_due_at,
                        severity=nf.severity,
                        title=nf.title[:512],
                        message=nf.message,
                        file_path=nf.file_path,
                        line_start=nf.line_start,
                        line_end=nf.line_end,
                        snippet=nf.snippet,
                        risk_score=nf.risk_score(criticality=project.criticality),
                        status=status,
                        fingerprint=fp,
                        ai_verdict=ai_verdict,
                        ai_rationale=ai_rationale,
                        countermeasures=_countermeasures_for(nf, nf.vuln_family, nf.severity),
                        raw_payload=nf.raw,
                        actor_user_id=user.id,
                        commit=False,
                    )


                open_findings = [
                    nf
                    for nf in findings_out
                    if not (
                        bool((nf.raw or {}).get("is_suppressed"))
                        or str((nf.raw or {}).get("canonical_fingerprint") or nf.fingerprint()) in suppressed
                    )
                ]
                open_count = len(open_findings)
                max_risk = max(
                    (
                        float(
                            (nf.raw or {}).get("effective_priority_score")
                            or nf.risk_score(criticality=project.criticality)
                        )
                        for nf in open_findings
                    ),
                    default=0.0,
                )

                fail_at = (options.get("fail_severity") or "off").lower()
                policy_failed = False
                if fail_at != "off":
                    threshold = _SEVERITY_RANK.get(fail_at, 99)
                    for nf in open_findings:
                        if _SEVERITY_RANK.get((nf.severity or "").lower(), 0) >= threshold:
                            policy_failed = True
                            break

                summary = {
                    "findings_count": len(findings_out),
                    "raw_findings_count": raw_findings_count,
                    "correlated_findings_count": len(findings_out),
                    "deduplicated_count": corr_result.deduplicated_count,
                    "kev_count": kev_count,
                    "open_count": open_count,
                    "suppressed_count": suppressed_count,
                    "by_severity": dict(severity_counts),
                    "by_family": dict(family_counts),
                    "engines": engine_meta,
                    "scan_mode": scan.scan_mode,
                    "scan_scope": scan.scan_scope or "full",
                    "security_level": scan.security_level,
                    "options": options,
                    "ai_status": ai_status,
                    "ai_report": ai_report,
                    "max_risk": max_risk,
                    "commit_short": scan.commit_short,
                    "commit_sha": scan.commit_sha,
                    "workspace_purged": True,
                    "policy_failed": policy_failed,
                    "fail_severity": fail_at,
                }
                err_msg = (
                    f"Severity policy failed: open finding at or above '{fail_at}'."[:1000]
                    if policy_failed
                    else None
                )
                scan = (
                    append_scan_state(
                        session,
                        scan.id,
                        status="failed" if policy_failed else "completed",
                        error_message=err_msg,
                        clear_error=(not policy_failed),
                        raw_findings_count=raw_findings_count,
                        correlated_findings_count=len(findings_out),
                        kev_findings_count=kev_count,
                        findings_count=len(findings_out),
                        max_risk=max_risk,
                        summary=summary,
                        risk_summary={"max_risk": max_risk, "open_findings": open_count, "by_severity": dict(severity_counts)},
                        finished_at=utcnow(),
                        eta_seconds=0,
                        actor_user_id=user.id,
                        reason="policy_failed" if policy_failed else "scan_completed",
                        commit=True,
                    )
                    or scan
                )
                _update_pipeline_step(
                    session,
                    scan,
                    "reporting",
                    status="failed" if policy_failed else "completed",
                    detail=f"Policy failed ({open_count} open)" if policy_failed else f"Published {len(findings_out)} canonical finding(s)",
                )
                _set_progress(
                    session,
                    scan,
                    phase="failed" if policy_failed else "completed",
                    percent=100,
                    eta_remaining=0,
                    log=(
                        f"Policy failed — {open_count} open finding(s)"
                        if policy_failed
                        else f"Scan complete — {len(findings_out)} finding(s)"
                    ),
                )
                _notify(session, scan, project, user, summary)
                _alert_ops(session, scan, project, user, engine_meta)
                _log_scan_outcome(
                    scan,
                    project,
                    user,
                    findings=len(findings_out),
                    open_count=open_count,
                    max_risk=max_risk,
                )
            except ScanCancelled:
                prev_steps = _read_progress(scan).get("steps") or []
                for s in prev_steps:
                    if s.get("status") == "running":
                        _update_pipeline_step(session, scan, str(s.get("id")), status="failed", detail="Cancelled")
                scan = (
                    append_scan_state(
                        session,
                        scan.id,
                        status="cancelled",
                        error_message="Scan cancelled by user.",
                        finished_at=utcnow(),
                        eta_seconds=0,
                        actor_user_id=user.id,
                        reason="scan_cancelled",
                        commit=True,
                    )
                    or scan
                )
                _set_progress(
                    session,
                    scan,
                    phase="cancelled",
                    percent=100,
                    eta_remaining=0,
                    log="Scan cancelled",
                )
                _notify(session, scan, project, user, {"findings_count": 0})
                _log_scan_outcome(scan, project, user)
            except CloneError as exc:
                _update_pipeline_step(session, scan, "clone", status="failed", detail=str(exc)[:140])
                scan = (
                    append_scan_state(
                        session,
                        scan.id,
                        status="failed",
                        error_message=str(exc)[:1000],
                        finished_at=utcnow(),
                        eta_seconds=0,
                        actor_user_id=user.id,
                        reason="clone_failed",
                        commit=True,
                    )
                    or scan
                )
                _set_progress(
                    session,
                    scan,
                    phase="failed",
                    percent=100,
                    eta_remaining=0,
                    log=f"Clone failed: {str(exc)[:160]}",
                )
                _notify(session, scan, project, user, {"findings_count": 0})
                _alert_ops(session, scan, project, user, engine_meta)
                _log_scan_outcome(scan, project, user)
            except Exception as exc:
                logger.exception("Scan %s failed", scan.id)
                prev_steps = _read_progress(scan).get("steps") or []
                for s in prev_steps:
                    if s.get("status") == "running":
                        _update_pipeline_step(session, scan, str(s.get("id")), status="failed", detail=str(exc)[:140])
                scan = (
                    append_scan_state(
                        session,
                        scan.id,
                        status="failed",
                        error_message=str(exc)[:1000],
                        finished_at=utcnow(),
                        eta_seconds=0,
                        actor_user_id=user.id,
                        reason="scan_failed",
                        commit=True,
                    )
                    or scan
                )
                _set_progress(
                    session,
                    scan,
                    phase="failed",
                    percent=100,
                    eta_remaining=0,
                    log=f"Scan failed: {str(exc)[:160]}",
                )
                _notify(session, scan, project, user, {"findings_count": 0})
                _alert_ops(session, scan, project, user, engine_meta)
                _log_scan_outcome(scan, project, user)
    finally:
        cleanup_workdir(workdir)


def _worker_loop() -> None:
    while True:
        try:
            scan_id = _queue.get(timeout=1.0)
        except Empty:
            continue
        try:
            run_scan_job(scan_id)
        except Exception as exc:
            logger.debug("Scan worker job failed cleanly: %s", exc)
        finally:
            _queue.task_done()


def _recover_orphaned_scans() -> None:
    try:
        purge_all_scan_workdirs()
        with db.SessionLocal() as session:
            rows = list_scans(session, status_in=["queued", "running"], limit=200)
            requeue_ids: list[str] = []
            for scan in rows:
                if scan.cancel_requested:
                    append_scan_state(
                        session,
                        scan.id,
                        status="cancelled",
                        finished_at=utcnow(),
                        eta_seconds=0,
                        reason="orphan_cancelled",
                        commit=False,
                    )
                    upsert_scan_progress(
                        session,
                        scan.id,
                        {
                            "phase": "cancelled",
                            "label": PHASE_LABELS["cancelled"],
                            "percent": 100,
                            "eta_remaining_seconds": 0,
                        },
                        commit=False,
                    )
                    continue
                append_scan_state(
                    session,
                    scan.id,
                    status="queued",
                    clear_error=True,
                    clear_finished_at=True,
                    reason="orphan_requeued",
                    commit=False,
                )
                upsert_scan_progress(
                    session,
                    scan.id,
                    {
                        "phase": "queued",
                        "label": PHASE_LABELS["queued"],
                        "percent": 0,
                        "eta_remaining_seconds": scan.eta_seconds,
                    },
                    commit=False,
                )
                requeue_ids.append(scan.id)
            session.commit()
            for sid in requeue_ids:
                _queue.put(sid)
    except Exception as exc:
        logger.debug("Orphaned scan recovery skipped: %s", exc)


def ensure_scan_worker() -> None:
    global _worker_started
    with _lock:
        if _worker_started:
            return
        thread = threading.Thread(target=_worker_loop, name="veritas-scan-worker", daemon=True)
        thread.start()
        _worker_started = True
        _recover_orphaned_scans()


def enqueue_scan(scan_id: str) -> None:
    ensure_scan_worker()
    log_action("SCAN", "scan_enqueued", target=scan_id)
    _queue.put(scan_id)
