from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.services.correlator import correlate_findings
from app.services.engines.trivy_sbom import generate_and_persist_sbom
from app.services.store_common import FindingView
from app.services.store_scans import (
    append_scan_state,
    create_finding_occurrence,
    list_suppressions,
)
from app.services.threat_intel import (
    build_executive_intel_context,
    enrich_findings_with_intel,
)


def execute_phase6a_post_processing(
    db: Session,
    scan: Any,
    repo_workdir: str,
    raw_engine_findings: list[dict],
    auto_fetch_missing_epss: bool = True,
) -> tuple[list[FindingView], dict]:
    """Post-processes scan findings via v2 append-only ledger stores."""
    sbom_result = generate_and_persist_sbom(
        db=db,
        scan_id=scan.id,
        project_id=scan.project_id,
        repo_workdir=repo_workdir,
    )
    combined_raw_findings = list(raw_engine_findings) + list(sbom_result.license_findings)
    suppressed_fps = {
        s.fingerprint for s in list_suppressions(db, scan.project_id, status_filter="approved") if s.fingerprint
    }
    correlation_summary = correlate_findings(
        raw_findings=combined_raw_findings,
        suppressed_fingerprints=suppressed_fps,
    )
    enriched_dicts = enrich_findings_with_intel(
        db=db,
        findings=correlation_summary.findings,
        auto_fetch_missing_epss=auto_fetch_missing_epss,
    )

    persisted_findings: list[FindingView] = []
    for item in enriched_dicts:
        matched_engines = item.get("matched_engines") or [item.get("engine") or "unknown"]
        f_view = create_finding_occurrence(
            db,
            scan_id=scan.id,
            engine=str(item.get("engine") or matched_engines[0]),
            vuln_family=str(item.get("category") or "sast"),
            severity=str(item.get("severity") or "medium"),
            title=str(item.get("title") or "Security Finding"),
            message=str(item.get("description") or ""),
            file_path=str(item.get("file_path") or "unknown"),
            line_start=int(item.get("line_number") or 0),
            cwe=item.get("cwe"),
            owasp_category=item.get("owasp"),
            snippet=item.get("code_snippet") or item.get("snippet"),
            fingerprint=str(item.get("fingerprint") or ""),
            status="false_positive" if item.get("is_suppressed") else str(item.get("status") or "open"),
            cve_id=item.get("cve_id"),
            matched_engines=matched_engines,
            confidence_level=str(item.get("confidence_level") or "medium"),
            epss_score=item.get("epss_score"),
            epss_percentile=item.get("epss_percentile"),
            is_kev=bool(item.get("is_kev", False)),
            kev_due_date=item.get("kev_due_date"),
            effective_priority_score=float(item.get("effective_priority_score") or 0.0),
            raw_payload=item,
            commit=False,
        )
        persisted_findings.append(f_view)

    append_scan_state(
        db,
        scan.id,
        raw_findings_count=correlation_summary.raw_findings_count,
        correlated_findings_count=correlation_summary.correlated_findings_count,
        kev_findings_count=sum(1 for f in enriched_dicts if f.get("is_kev")),
        commit=True,
    )

    exec_intel_context = build_executive_intel_context(
        raw_findings_count=correlation_summary.raw_findings_count,
        correlated_findings=enriched_dicts,
    )
    return persisted_findings, exec_intel_context
