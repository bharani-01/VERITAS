"""Final AI executive report + countermeasures (Groq primary, OpenRouter fallback, fail-open)."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import re
import time
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import (
    GROQ_API_KEY,
    GROQ_MODEL,
    OPENROUTER_API_KEY,
    OPENROUTER_FREE_MODELS,
    OPENROUTER_REPORT_MODEL,
    reload_env,
)
from app.services.engines.normalize import NormalizedFinding

logger = logging.getLogger(__name__)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
_MAX_FINDINGS = 20
_TIMEOUT = 26.0
_CANDIDATE_WALL_TIMEOUT = 32.0
_TOTAL_WALL_TIMEOUT = 48.0
_SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _openrouter_candidates() -> list[str]:
    explicit = (os.getenv("OPENROUTER_REPORT_MODEL") or "").strip()
    base = [explicit] if explicit else []
    for mid in (OPENROUTER_REPORT_MODEL, *OPENROUTER_FREE_MODELS):
        if mid and mid not in base:
            base.append(mid)
    return base


def _provider() -> tuple[str, str, list[str], dict[str, str]] | None:
    """Resolve active LLM endpoint: Groq primary, top free OpenRouter models fallback."""
    reload_env()
    groq_key = (os.getenv("GROQ_API_KEY") or os.getenv("AI_API_KEY") or GROQ_API_KEY or "").strip()
    if groq_key:
        model = (
            os.getenv("GROQ_REPORT_MODEL") or os.getenv("GROQ_MODEL") or GROQ_MODEL or "openai/gpt-oss-120b"
        ).strip()
        return (
            "groq",
            GROQ_URL,
            [model],
            {"Authorization": f"Bearer {groq_key}", "Content-Type": "application/json"},
        )

    or_key = (os.getenv("OPENROUTER_API_KEY") or OPENROUTER_API_KEY or "").strip()
    if or_key:
        public_url = (os.getenv("PUBLIC_APP_URL") or "https://veritas.trackifyapp.co.in").rstrip("/")
        return (
            "openrouter",
            OPENROUTER_URL,
            _openrouter_candidates(),
            {
                "Authorization": f"Bearer {or_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": public_url,
                "X-Title": "VERITAS",
            },
        )
    return None


def _rank_key(finding: NormalizedFinding) -> tuple[int, float, int]:
    raw = finding.raw if isinstance(finding.raw, dict) else {}
    return (
        1 if raw.get("is_kev") else 0,
        float(raw.get("effective_priority_score") or 0.0),
        _SEVERITY_WEIGHT.get((finding.severity or "").lower(), 0),
    )


def _parse_json_object(content: str) -> dict[str, Any] | None:
    text = (content or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*\r?\n?", "", text, flags=re.I)
        text = re.sub(r"\r?\n?```\s*$", "", text).strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, flags=re.S)
        if m:
            try:
                parsed = json.loads(m.group(0))
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
        return None


def generate_final_report(
    findings: list[NormalizedFinding],
    *,
    project_name: str,
    target: str,
    intel_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return {status, report_markdown, countermeasures, model, provider}. Never raises."""
    provider = _provider()
    if not provider:
        return {"status": "skipped_no_key", "report_markdown": None, "countermeasures": {}}

    provider_name, endpoint_url, candidate_models, headers = provider
    ranked = sorted(findings, key=_rank_key, reverse=True)[:_MAX_FINDINGS]

    if not ranked:
        md = (
            f"# VERITAS security summary\n\n"
            f"**Project:** {project_name}\n**Target:** {target}\n\n"
            f"No findings were reported by the security scan.\n"
        )
        return {
            "status": "ok_empty",
            "report_markdown": md,
            "countermeasures": {},
            "model": candidate_models[0],
            "provider": provider_name,
        }

    layer_map = {
        "gitleaks": "Secrets Detection",
        "trufflehog": "Verified Secrets",
        "detect_secrets": "Secret Heuristics",
        "osv": "Dependency Audit",
        "pip_audit": "Python Dependencies",
        "trivy": "Supply Chain & Config",
        "trivy_license": "License Compliance",
        "semgrep": "Static Code Analysis",
        "bandit": "Python Security",
        "njsscan": "Node.js Security",
        "checkov": "Infrastructure as Code",
        "hadolint": "Container Security",
        "shellcheck": "Shell Script Security",
        "veritas_dast": "Live Web Probe",
    }

    payload = []
    for i, f in enumerate(ranked):
        raw_meta = f.raw if isinstance(f.raw, dict) else {}
        matched = raw_meta.get("matched_engines") or ([f.engine] if f.engine else [])
        payload.append(
            {
                "i": i,
                "title": (f.title or "")[:200],
                "severity": f.severity,
                "family": f.vuln_family,
                "analysis_layer": layer_map.get((f.engine or "").lower(), "VERITAS Security"),
                "cross_layer_confirmations": len(matched),
                "cve_id": raw_meta.get("cve_id"),
                "is_kev": bool(raw_meta.get("is_kev", False)),
                "epss_score": raw_meta.get("epss_score"),
                "priority_score": raw_meta.get("effective_priority_score"),
                "path": (f.file_path or "")[:200],
                "message": (f.message or "")[:400],
            }
        )

    system = (
        "You are a security engineer writing a VERITAS scan report. "
        "Return JSON only with shape: "
        '{"summary_markdown":"...","fixes":[{"i":0,"steps":["step1","step2"]}]} . '
        "summary_markdown MUST be concise GitHub-Flavored Markdown (250-450 words): "
        "start with '# VERITAS Scan Executive Summary', then '##' sections "
        "(Active Exploits & Threat Intelligence, Critical Issues, Themes, Prioritized Fixes), "
        "highlight any CISA KEV actively exploited CVEs, top EPSS probability scores, and cross-layer "
        "deduplication savings first, use '- ' bullet lists for findings and P1/P2 fixes (bold the priority label), "
        "and blank lines between sections. Provide concise 1-2 step fixes for at most the top 10 findings. "
        "Never mention third-party scanner, tool, engine, or AI vendor names; refer only to VERITAS analysis layers. "
        "No surrounding prose outside JSON."
    )
    user_msg = json.dumps(
        {
            "project": project_name,
            "target": target,
            "threat_intel_and_correlation": intel_summary or {},
            "findings": payload,
        },
        ensure_ascii=False,
    )

    last_status = "failed_open"
    last_code: int | None = None
    last_error: str | None = None
    parsed: dict[str, Any] | None = None
    used_model = candidate_models[0]
    overall_deadline = time.monotonic() + _TOTAL_WALL_TIMEOUT
    http_timeout = httpx.Timeout(connect=8.0, read=_TIMEOUT, write=10.0, pool=8.0)

    def _call_candidate(payload_json: dict[str, Any]) -> httpx.Response:
        with httpx.Client(timeout=http_timeout) as client:
            resp = client.post(endpoint_url, headers=headers, json=payload_json)
            if resp.status_code == 400:
                err_low = (resp.text or "").lower()
                retry_json = dict(payload_json)
                changed = False
                if "response_format" in err_low and "response_format" in retry_json:
                    retry_json.pop("response_format", None)
                    changed = True
                if "reasoning" in err_low and "reasoning" in retry_json:
                    retry_json.pop("reasoning", None)
                    changed = True
                if changed:
                    resp = client.post(endpoint_url, headers=headers, json=retry_json)
            return resp

    try:
        for candidate in candidate_models:
            remaining = overall_deadline - time.monotonic()
            if remaining <= 2.0:
                last_status = "failed_timeout"
                break
            used_model = candidate
            body_json: dict[str, Any] = {
                "model": candidate,
                "temperature": 0.2,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user_msg},
                ],
            }
            if provider_name == "openrouter":
                body_json["reasoning"] = {"effort": "low"}
                body_json["max_tokens"] = 1800

            pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            fut = pool.submit(_call_candidate, body_json)
            try:
                resp = fut.result(timeout=min(_CANDIDATE_WALL_TIMEOUT, remaining))
            except concurrent.futures.TimeoutError:
                pool.shutdown(wait=False, cancel_futures=True)
                last_status = "failed_timeout"
                last_error = f"Timed out waiting for {candidate}"
                logger.warning("ai report (%s:%s) wall-clock timeout", provider_name, candidate)
                continue
            finally:
                pool.shutdown(wait=False)

            if resp.status_code >= 400:
                last_status = "failed_http"
                last_code = resp.status_code
                logger.warning(
                    "ai report (%s:%s) http %s: %s",
                    provider_name,
                    candidate,
                    resp.status_code,
                    (resp.text or "")[:200],
                )
                continue

            body = resp.json()
            used_model = str(body.get("model") or candidate)
            content = (((body.get("choices") or [{}])[0].get("message") or {}).get("content")) or ""
            parsed = _parse_json_object(content)
            if parsed:
                break
            last_status = "failed_parse"
            logger.warning("ai report (%s:%s) returned unparseable/empty JSON", provider_name, candidate)

        if not parsed:
            out: dict[str, Any] = {"status": last_status, "report_markdown": None, "countermeasures": {}}
            if last_code is not None:
                out["code"] = last_code
            if last_error is not None:
                out["error"] = last_error
            return out

        report = str(parsed.get("summary_markdown") or "").strip()[:20000]
        fixes_raw = parsed.get("fixes") if isinstance(parsed.get("fixes"), list) else []
        countermeasures: dict[int, list[str]] = {}
        for row in fixes_raw:
            if not isinstance(row, dict):
                continue
            try:
                i = int(row.get("i"))
            except (TypeError, ValueError):
                continue
            steps = row.get("steps")
            if isinstance(steps, list) and steps:
                countermeasures[i] = [str(s)[:400] for s in steps[:8]]

        # Apply onto ranked findings raw for callers that map by index
        for i, steps in countermeasures.items():
            if 0 <= i < len(ranked):
                ranked[i].raw = {
                    **(ranked[i].raw or {}),
                    "ai_fix_steps": steps,
                }

        if not report:
            report = f"# VERITAS security summary\n\nReviewed {len(ranked)} finding(s) for **{project_name}**.\n"

        return {
            "status": "ok",
            "report_markdown": report,
            "countermeasures": countermeasures,
            "model": used_model,
            "provider": provider_name,
            "findings_in_report": len(ranked),
        }
    except Exception as exc:
        logger.warning("ai report (%s) failed: %s", provider_name, str(exc)[:200])
        return {
            "status": "failed_open",
            "report_markdown": None,
            "countermeasures": {},
            "error": str(exc)[:200],
        }


def generate_scan_ai_summary(session: Session, scan_id: str) -> dict[str, Any]:
    """Generate/refresh and persist AI Executive Summary for an existing completed scan."""
    from app.models.workspace import Finding, Project, Scan

    scan = session.get(Scan, scan_id)
    if not scan:
        raise ValueError("Scan not found")
    project = session.get(Project, scan.project_id)
    project_name = project.name if project else scan.target

    rows = list(session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all())

    nf_items: list[tuple[NormalizedFinding, Finding]] = []
    for row in rows:
        try:
            matched = json.loads(row.matched_engines_json or "[]")
            if not isinstance(matched, list) or not matched:
                matched = [row.engine]
        except Exception:
            matched = [row.engine]
        nf = NormalizedFinding(
            engine=row.engine,
            title=row.title,
            severity=row.severity,
            rule_id=row.rule_id,
            vuln_family=row.vuln_family or "other",
            cwe=row.cwe,
            owasp_category=row.owasp_category,
            message=row.message,
            file_path=row.file_path,
            line_start=row.line_start,
            line_end=row.line_end,
            snippet=row.snippet,
            raw={
                "finding_id": row.id,
                "matched_engines": matched,
                "cve_id": row.cve_id,
                "is_kev": bool(getattr(row, "is_kev", False)),
                "epss_score": getattr(row, "epss_score", None),
                "effective_priority_score": float(
                    getattr(row, "effective_priority_score", None) or row.risk_score or 0.0
                ),
            },
        )
        nf_items.append((nf, row))

    try:
        summary = json.loads(scan.summary_json) if scan.summary_json else {}
        if not isinstance(summary, dict):
            summary = {}
    except Exception:
        summary = {}

    kev_count = sum(1 for _, r in nf_items if getattr(r, "is_kev", False))
    raw_count = int(getattr(scan, "raw_findings_count", None) or summary.get("raw_findings_count") or len(nf_items))
    dedup_count = int(summary.get("deduplicated_count") or max(0, raw_count - len(nf_items)))
    intel_summary = {
        "headline": (
            f"Correlated {raw_count} raw hits into {len(nf_items)} unique findings; "
            f"{kev_count} are in CISA KEV"
        ),
        "raw_findings_count": raw_count,
        "correlated_findings_count": len(nf_items),
        "deduplicated_count": dedup_count,
        "kev_count": kev_count,
    }

    report_meta = generate_final_report(
        [nf for nf, _ in nf_items],
        project_name=project_name,
        target=scan.target,
        intel_summary=intel_summary,
    )

    ai_status = report_meta.get("status") or "failed_open"
    report_markdown = report_meta.get("report_markdown")
    summary["ai_status"] = ai_status

    engines = [
        e
        for e in (summary.get("engines") or [])
        if isinstance(e, dict) and e.get("engine") not in {"groq_report", "veritas_ai_report"}
    ]
    engines.append(
        {
            "engine": "veritas_ai_report",
            "status": ai_status,
            "findings_in_report": report_meta.get("findings_in_report"),
        }
    )
    summary["engines"] = engines

    if ai_status in {"ok", "ok_empty"} and report_markdown:
        summary["ai_report"] = report_markdown
        by_id = {row.id: (nf, row) for nf, row in nf_items}
        for nf, _ in nf_items:
            raw_data = nf.raw if isinstance(nf.raw, dict) else {}
            steps = raw_data.get("ai_fix_steps")
            fid = raw_data.get("finding_id")
            if isinstance(steps, list) and steps and fid in by_id:
                row = by_id[fid][1]
                try:
                    existing_cm = json.loads(row.countermeasures_json or "[]")
                    if not isinstance(existing_cm, list):
                        existing_cm = []
                except Exception:
                    existing_cm = []
                filtered = [
                    c for c in existing_cm if isinstance(c, dict) and c.get("title") != "AI recommended fix"
                ]
                updated_cm = [{"title": "AI recommended fix", "steps": steps, "severity": row.severity}, *filtered]
                row.countermeasures_json = json.dumps(updated_cm)
                session.add(row)
    else:
        summary.setdefault("ai_report", None)

    scan.summary_json = json.dumps(summary)
    session.add(scan)
    session.commit()
    return report_meta
