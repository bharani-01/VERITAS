"""Finding investigation and remediation persistence tools for AI executive reporting."""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from app.services.engines.normalize import NormalizedFinding

SEVERITY_WEIGHT: dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}

LAYER_MAP: dict[str, str] = {
    "gitleaks": "Secrets Detection",
    "trufflehog": "Verified Secrets",
    "detect_secrets": "Secret Heuristics",
    "detect-secrets": "Secret Heuristics",
    "osv": "Dependency Audit",
    "osv-scanner": "Dependency Audit",
    "osv_scanner": "Dependency Audit",
    "pip_audit": "Python Dependencies",
    "pip-audit": "Python Dependencies",
    "trivy": "Supply Chain & Config",
    "trivy_sca": "Supply Chain Audit",
    "trivy_license": "License Compliance",
    "semgrep": "Static Code Analysis",
    "bandit": "Python Security",
    "njsscan": "Node.js Security",
    "checkov": "Infrastructure as Code",
    "hadolint": "Container Security",
    "shellcheck": "Shell Script Security",
    "openrouter_review": "VERITAS AI Review",
    "veritas_dast": "Live Web Probe",
    "dast": "Live Web Probe",
}

_VENDOR_REPLACEMENTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bopenrouter/", re.I), "veritas-ai/"),
    (re.compile(r"\bopenrouter\b", re.I), "VERITAS AI"),
    (re.compile(r"\bgroq\s+triage\b", re.I), "VERITAS AI"),
    (re.compile(r"\bgroq\b", re.I), "VERITAS AI"),
    (re.compile(r"\btrufflehog\s*:\s*", re.I), "Verified secret: "),
    (re.compile(r"\btrufflehog\b", re.I), "Secret verifier"),
    (re.compile(r"\bdetect[-_]secrets\s*:\s*", re.I), "Entropy secret: "),
    (re.compile(r"\bdetect[-_]secrets\b", re.I), "secret heuristics"),
    (re.compile(r"\bhadolint\s+", re.I), "Dockerfile "),
    (re.compile(r"\bhadolint\b", re.I), "Container audit"),
    (re.compile(r"\bshellcheck\s+", re.I), "Shell script "),
    (re.compile(r"\bshellcheck\b", re.I), "Shell audit"),
    (re.compile(r"\bsemgrep\b", re.I), "VERITAS SAST"),
    (re.compile(r"\bgitleaks\b", re.I), "VERITAS Secrets"),
    (re.compile(r"\btrivy\b", re.I), "VERITAS SCA"),
    (re.compile(r"\bpip[-_]audit\b", re.I), "Python package audit"),
    (re.compile(r"\bcheckov\b", re.I), "VERITAS IaC"),
    (re.compile(r"\bbandit\b", re.I), "Python security audit"),
    (re.compile(r"\bnjsscan\b", re.I), "Node.js security audit"),
    (re.compile(r"\bosv[-_]scanner\b", re.I), "Dependency advisory"),
    (re.compile(r"\bosv\b(?!-)", re.I), "Dependency advisory"),
]


def sanitize_vendor_text(text: str | None) -> str:
    """Replace internal third-party engine and AI provider names with VERITAS layer terms."""
    if not text:
        return ""
    cleaned = text
    for pat, repl in _VENDOR_REPLACEMENTS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def layer_label(engine: str | None, vuln_family: str | None = None) -> str:
    eng = (engine or "").strip().lower()
    if eng in LAYER_MAP:
        return LAYER_MAP[eng]
    fam = (vuln_family or "").strip().lower()
    if fam in {"secret", "secrets"}:
        return "Secrets Detection"
    if fam in {"sca", "dependency"}:
        return "Dependency Audit"
    if fam == "license":
        return "License Compliance"
    if fam == "iac":
        return "Infrastructure as Code"
    if fam in {"container", "dockerfile"}:
        return "Container Security"
    if fam == "dast":
        return "Live Web Probe"
    return "VERITAS Security"


def rank_key(finding: NormalizedFinding) -> tuple[int, float, int, str, str]:
    raw = finding.raw if isinstance(finding.raw, dict) else {}
    return (
        1 if raw.get("is_kev") else 0,
        float(raw.get("effective_priority_score") or 0.0),
        SEVERITY_WEIGHT.get((finding.severity or "").lower(), 0),
        (finding.file_path or ""),
        (finding.title or ""),
    )


def _top_dir(file_path: str | None) -> str:
    if not file_path:
        return "(root)"
    clean = file_path.strip().replace("\\", "/").lstrip("./")
    if not clean:
        return "(root)"
    parts = [p for p in clean.split("/") if p]
    if len(parts) <= 1:
        return parts[0] if parts else "(root)"
    return f"{parts[0]}/{parts[1]}" if len(parts) >= 3 else parts[0]


class _OverviewArgs(BaseModel):
    pass


class ListFindingsArgs(BaseModel):
    offset: int = Field(default=0, ge=0, description="Zero-based starting index into matching findings.")
    limit: int = Field(default=25, ge=1, le=25, description="Page size (1 to 25).")
    severity: Literal["critical", "high", "medium", "low", "info"] | None = Field(
        default=None, description="Optional severity filter."
    )
    layer: str | None = Field(
        default=None, description="Optional case-insensitive VERITAS security layer filter (e.g. 'Secrets Detection')."
    )
    only_kev: bool = Field(default=False, description="When true, return only CISA KEV exploited CVEs.")
    file_prefix: str | None = Field(
        default=None, description="Optional file path prefix to inspect a hotspot directory."
    )


class GetFindingDetailArgs(BaseModel):
    finding_ids: list[str] = Field(
        min_length=1,
        max_length=10,
        description="List of short finding IDs (e.g. ['F1', 'F2']) to inspect in full.",
    )


class RemediationItem(BaseModel):
    finding_id: str = Field(description="Finding ID from list_findings_page or overview (e.g. 'F1').")
    steps: list[str] = Field(min_length=1, max_length=6, description="Concrete 1-6 step fix actions.")


class SaveRemediationsArgs(BaseModel):
    items: list[RemediationItem] = Field(
        min_length=1,
        max_length=20,
        description="Remediation steps keyed by finding_id (up to 20 items per call).",
    )


class _ClusterDigestsArgs(BaseModel):
    max_clusters: int = Field(default=15, ge=1, le=30)


class ScanFindingToolbox:
    """In-memory, RBAC-scoped toolbox over all correlated findings of a single scan."""

    def __init__(
        self,
        findings: list[NormalizedFinding],
        *,
        project_name: str,
        target: str,
        intel_summary: dict[str, Any] | None = None,
    ) -> None:
        self.project_name = project_name
        self.target = target
        self.intel_summary = intel_summary or {}
        self.ranked: list[NormalizedFinding] = sorted(findings, key=rank_key, reverse=True)
        self.records: list[dict[str, Any]] = []
        self._id_to_index: dict[str, int] = {}
        self.inspected_ids: set[str] = set()
        self.countermeasures: dict[int, list[str]] = {}
        self.map_digests: list[str] = []

        for idx, nf in enumerate(self.ranked):
            fid = f"F{idx + 1}"
            raw_meta = nf.raw if isinstance(nf.raw, dict) else {}
            matched = raw_meta.get("matched_engines") or ([nf.engine] if nf.engine else [])
            layer = layer_label(nf.engine, nf.vuln_family)
            rec = {
                "index": idx,
                "fid": fid,
                "db_id": str(raw_meta.get("finding_id") or ""),
                "title": sanitize_vendor_text((nf.title or "")[:240]),
                "severity": (nf.severity or "info").lower(),
                "family": nf.vuln_family or "other",
                "layer": layer,
                "confirmations": len(matched) if isinstance(matched, list) else 1,
                "cve_id": raw_meta.get("cve_id"),
                "cwe": nf.cwe,
                "owasp": nf.owasp_category,
                "rule_id": sanitize_vendor_text(nf.rule_id or "") or None,
                "is_kev": bool(raw_meta.get("is_kev", False)),
                "epss_score": raw_meta.get("epss_score"),
                "priority_score": round(float(raw_meta.get("effective_priority_score") or 0.0), 2),
                "file_path": (nf.file_path or "")[:240],
                "line_start": nf.line_start,
                "line_end": nf.line_end,
                "message": sanitize_vendor_text((nf.message or "")[:1200]),
                "snippet": sanitize_vendor_text((nf.snippet or "")[:800]) if nf.snippet else None,
                "ai_verdict": raw_meta.get("ai_verdict"),
                "ai_rationale": sanitize_vendor_text(str(raw_meta.get("ai_rationale") or ""))[:400] or None,
            }
            self.records.append(rec)

            self._id_to_index[fid.lower()] = idx
            self._id_to_index[f"f-{idx}"] = idx
            self._id_to_index[str(idx)] = idx
            if rec["db_id"]:
                self._id_to_index[rec["db_id"].lower()] = idx

    @property
    def total_findings(self) -> int:
        return len(self.records)

    def _resolve_index(self, raw_id: str) -> int | None:
        key = (raw_id or "").strip().lower()
        if not key:
            return None
        if key in self._id_to_index:
            return self._id_to_index[key]
        if key.startswith("f") and key[1:].isdigit():
            pos = int(key[1:]) - 1
            if 0 <= pos < len(self.records):
                return pos
        return None

    def overview_stats(self) -> dict[str, Any]:
        sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        layer_counts: Counter[str] = Counter()
        family_counts: Counter[str] = Counter()
        cwe_counts: Counter[str] = Counter()
        file_counts: Counter[str] = Counter()
        file_max_sev: dict[str, str] = {}
        kev_highlights: list[dict[str, Any]] = []
        epss_candidates: list[dict[str, Any]] = []

        for r in self.records:
            sev = r["severity"] if r["severity"] in sev_counts else "info"
            sev_counts[sev] += 1
            layer_counts[r["layer"]] += 1
            family_counts[r["family"]] += 1
            if r["cwe"]:
                cwe_counts[str(r["cwe"])] += 1
            fp = r["file_path"] or "(repository-level)"
            file_counts[fp] += 1
            cur_max = file_max_sev.get(fp, "info")
            if SEVERITY_WEIGHT.get(sev, 0) > SEVERITY_WEIGHT.get(cur_max, 0):
                file_max_sev[fp] = sev

            if r["is_kev"]:
                kev_highlights.append(
                    {
                        "id": r["fid"],
                        "cve_id": r["cve_id"],
                        "title": r["title"],
                        "file": fp,
                        "priority_score": r["priority_score"],
                    }
                )
            if isinstance(r["epss_score"], (int, float)) and float(r["epss_score"]) > 0:
                epss_candidates.append(
                    {
                        "id": r["fid"],
                        "cve_id": r["cve_id"],
                        "epss_score": round(float(r["epss_score"]), 4),
                        "severity": sev,
                        "title": r["title"],
                    }
                )

        epss_candidates.sort(key=lambda item: float(item["epss_score"]), reverse=True)
        total = len(self.records)
        page_size = 25
        return {
            "project": self.project_name,
            "target": self.target,
            "total_findings": total,
            "page_size": page_size,
            "total_pages": math.ceil(total / page_size) if total else 0,
            "by_severity": sev_counts,
            "by_layer": [{"layer": k, "count": v} for k, v in layer_counts.most_common()],
            "top_families": [{"family": k, "count": v} for k, v in family_counts.most_common(12)],
            "top_cwes": [{"cwe": k, "count": v} for k, v in cwe_counts.most_common(10)],
            "top_hotspots": [
                {"path": p, "count": c, "max_severity": file_max_sev.get(p, "info")}
                for p, c in file_counts.most_common(10)
            ],
            "kev_highlights": kev_highlights[:15],
            "top_epss": epss_candidates[:10],
            "correlation": self.intel_summary,
        }

    def list_findings_page(self, args: ListFindingsArgs) -> dict[str, Any]:
        filtered = self.records
        if args.severity:
            sev = args.severity.lower()
            filtered = [r for r in filtered if r["severity"] == sev]
        if args.layer:
            needle = args.layer.strip().lower()
            filtered = [r for r in filtered if needle in r["layer"].lower()]
        if args.only_kev:
            filtered = [r for r in filtered if r["is_kev"]]
        if args.file_prefix:
            pref = args.file_prefix.strip().lower().lstrip("./")
            filtered = [r for r in filtered if pref in (r["file_path"] or "").lower()]

        total_matched = len(filtered)
        page = filtered[args.offset : args.offset + args.limit]
        for r in page:
            self.inspected_ids.add(r["fid"])

        items = [
            {
                "id": r["fid"],
                "title": r["title"][:180],
                "severity": r["severity"],
                "layer": r["layer"],
                "family": r["family"],
                "confirmations": r["confirmations"],
                "file": r["file_path"],
                "line": r["line_start"],
                "cwe": r["cwe"],
                "cve_id": r["cve_id"],
                "is_kev": r["is_kev"],
                "epss_score": r["epss_score"],
                "priority_score": r["priority_score"],
                "summary": r["message"][:220],
            }
            for r in page
        ]
        next_offset = args.offset + len(items)
        return {
            "total_matched": total_matched,
            "offset": args.offset,
            "limit": args.limit,
            "returned": len(items),
            "has_more": next_offset < total_matched,
            "next_offset": next_offset if next_offset < total_matched else None,
            "inspected_total": len(self.inspected_ids),
            "items": items,
        }

    def get_finding_detail(self, args: GetFindingDetailArgs) -> dict[str, Any]:
        found: list[dict[str, Any]] = []
        not_found: list[str] = []
        for raw_id in args.finding_ids:
            idx = self._resolve_index(raw_id)
            if idx is None:
                not_found.append(raw_id)
                continue
            r = self.records[idx]
            self.inspected_ids.add(r["fid"])
            found.append(
                {
                    "id": r["fid"],
                    "title": r["title"],
                    "severity": r["severity"],
                    "layer": r["layer"],
                    "family": r["family"],
                    "file": r["file_path"],
                    "line_start": r["line_start"],
                    "line_end": r["line_end"],
                    "rule_id": r["rule_id"],
                    "cwe": r["cwe"],
                    "owasp": r["owasp"],
                    "cve_id": r["cve_id"],
                    "is_kev": r["is_kev"],
                    "epss_score": r["epss_score"],
                    "priority_score": r["priority_score"],
                    "message": r["message"],
                    "snippet": r["snippet"],
                }
            )
        return {"findings": found, "not_found": not_found}

    def cluster_digests(self, max_clusters: int = 15) -> dict[str, Any]:
        buckets: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for r in self.records:
            buckets[(r["layer"], _top_dir(r["file_path"]))].append(r)

        def _cluster_sort(item: tuple[tuple[str, str], list[dict[str, Any]]]) -> tuple[int, int, int]:
            rows = item[1]
            has_kev = 1 if any(x["is_kev"] for x in rows) else 0
            max_sev = max((SEVERITY_WEIGHT.get(x["severity"], 0) for x in rows), default=0)
            return (has_kev, max_sev, len(rows))

        ordered = sorted(buckets.items(), key=_cluster_sort, reverse=True)
        clusters = []
        for (layer, directory), rows in ordered[:max_clusters]:
            sev_c = Counter(x["severity"] for x in rows)
            cwes = [k for k, _ in Counter(x["cwe"] for x in rows if x["cwe"]).most_common(4)]
            titles = []
            seen_t: set[str] = set()
            for x in rows:
                t = x["title"][:120]
                if t not in seen_t:
                    seen_t.add(t)
                    titles.append(f"{x['fid']}: {t}")
                if len(titles) >= 5:
                    break
            clusters.append(
                {
                    "layer": layer,
                    "directory": directory,
                    "count": len(rows),
                    "by_severity": dict(sev_c),
                    "top_cwes": cwes,
                    "sample_findings": titles,
                }
            )
        return {
            "total_clusters": len(ordered),
            "returned_clusters": len(clusters),
            "clusters": clusters,
            "llm_map_digests": self.map_digests,
        }

    def save_finding_remediations(self, args: SaveRemediationsArgs) -> dict[str, Any]:
        saved_ids: list[str] = []
        ignored_ids: list[str] = []
        for item in args.items:
            idx = self._resolve_index(item.finding_id)
            if idx is None:
                ignored_ids.append(item.finding_id)
                continue
            cleaned_steps = [
                sanitize_vendor_text(s.strip())[:400]
                for s in item.steps
                if isinstance(s, str) and s.strip()
            ][:8]
            if not cleaned_steps:
                ignored_ids.append(item.finding_id)
                continue
            self.countermeasures[idx] = cleaned_steps
            nf = self.ranked[idx]
            nf.raw = {
                **(nf.raw if isinstance(nf.raw, dict) else {}),
                "ai_fix_steps": cleaned_steps,
            }
            saved_ids.append(self.records[idx]["fid"])
        return {
            "saved_count": len(saved_ids),
            "saved_ids": saved_ids,
            "ignored_ids": ignored_ids,
            "total_saved": len(self.countermeasures),
        }

    def build_map_batches(self, max_batches: int = 3) -> list[list[dict[str, Any]]]:
        """Partition all compact findings into up to `max_batches` evenly sized slices for Map summarization."""
        if not self.records:
            return []
        compact = [
            {
                "id": r["fid"],
                "title": r["title"][:120],
                "severity": r["severity"],
                "layer": r["layer"],
                "file": Path(r["file_path"]).as_posix()[:100] if r["file_path"] else "",
                "cwe": r["cwe"],
                "cve_id": r["cve_id"],
                "is_kev": r["is_kev"],
            }
            for r in self.records
        ]
        chunk_size = max(1, math.ceil(len(compact) / max_batches))
        return [compact[i : i + chunk_size] for i in range(0, len(compact), chunk_size)][:max_batches]

    @staticmethod
    def tool_schemas() -> list[dict[str, Any]]:
        """Provider-safe OpenAI function schemas (no $defs/$ref or anyOf unions)."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "get_scan_overview_stats",
                    "description": (
                        "Return deterministic severity, security-layer, CWE, file hotspot, "
                        "and KEV/EPSS totals across 100% of findings in this scan."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {},
                        "required": [],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "list_findings_page",
                    "description": (
                        "Page through prioritized security findings (up to 25 per call). "
                        "Use incrementing offsets or filters to review all findings."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "offset": {
                                "type": "integer",
                                "description": "Zero-based starting index into matching findings.",
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Page size between 1 and 25.",
                            },
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low", "info"],
                                "description": "Optional severity filter.",
                            },
                            "layer": {
                                "type": "string",
                                "description": "Optional VERITAS security layer filter (e.g. 'Secrets Detection').",
                            },
                            "only_kev": {
                                "type": "boolean",
                                "description": "When true, return only CISA KEV exploited CVEs.",
                            },
                            "file_prefix": {
                                "type": "string",
                                "description": "Optional file path prefix to inspect a hotspot directory.",
                            },
                        },
                        "required": [],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_finding_detail",
                    "description": (
                        "Fetch full description, CWE/OWASP metadata, and code snippet "
                        "for up to 10 finding IDs (e.g. ['F1', 'F2'])."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding_ids": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "List of short finding IDs (e.g. ['F1', 'F2']).",
                            },
                        },
                        "required": ["finding_ids"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_cluster_digests",
                    "description": (
                        "Return clustered summaries grouped by security layer and directory "
                        "covering every area of the repository."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "max_clusters": {
                                "type": "integer",
                                "description": "Maximum clusters to return (1-30).",
                            },
                        },
                        "required": [],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "save_finding_remediations",
                    "description": (
                        "Persist concrete 1-6 step remediation instructions onto priority "
                        "findings by finding_id (up to top 10 highest-risk findings)."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "items": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "finding_id": {
                                            "type": "string",
                                            "description": "Finding ID (e.g. 'F1').",
                                        },
                                        "steps": {
                                            "type": "array",
                                            "items": {"type": "string"},
                                            "description": "Concrete 1-6 step remediation actions.",
                                        },
                                    },
                                    "required": ["finding_id", "steps"],
                                },
                                "description": "Remediation items (up to 20 per call).",
                            },
                        },
                        "required": ["items"],
                    },
                },
            },
        ]

    def execute_tool(self, tool_name: str, raw_arguments: str) -> tuple[str, dict[str, Any]]:
        try:
            parsed_args = json.loads(raw_arguments) if raw_arguments and raw_arguments.strip() else {}
            if not isinstance(parsed_args, dict):
                parsed_args = {}
        except json.JSONDecodeError as exc:
            err = {"error": f"Invalid JSON arguments for {tool_name}: {exc.msg}"}
            return json.dumps(err), {"tool": tool_name, "error": True}

        try:
            if tool_name == "get_scan_overview_stats":
                _OverviewArgs.model_validate(parsed_args)
                result = self.overview_stats()
                return json.dumps(result, ensure_ascii=False), {
                    "tool": tool_name,
                    "detail": f"Loaded deterministic metrics across {self.total_findings} findings",
                }

            if tool_name == "list_findings_page":
                args = ListFindingsArgs.model_validate(parsed_args)
                result = self.list_findings_page(args)
                inspected = len(self.inspected_ids)
                scope_txt = f" ({args.severity})" if args.severity else f" ({args.layer})" if args.layer else ""
                return json.dumps(result, ensure_ascii=False), {
                    "tool": tool_name,
                    "inspected": inspected,
                    "total_findings": self.total_findings,
                    "detail": f"Inspecting findings{scope_txt} ({inspected}/{self.total_findings})",
                }

            if tool_name == "get_finding_detail":
                args = GetFindingDetailArgs.model_validate(parsed_args)
                result = self.get_finding_detail(args)
                return json.dumps(result, ensure_ascii=False), {
                    "tool": tool_name,
                    "inspected": len(self.inspected_ids),
                    "total_findings": self.total_findings,
                    "detail": f"Deep-inspecting {len(result['findings'])} priority finding(s)",
                }

            if tool_name == "get_cluster_digests":
                args = _ClusterDigestsArgs.model_validate(parsed_args)
                result = self.cluster_digests(max_clusters=args.max_clusters)
                return json.dumps(result, ensure_ascii=False), {
                    "tool": tool_name,
                    "detail": f"Reviewing {result['total_clusters']} repository risk cluster(s)",
                }

            if tool_name == "save_finding_remediations":
                args = SaveRemediationsArgs.model_validate(parsed_args)
                result = self.save_finding_remediations(args)
                return json.dumps(result, ensure_ascii=False), {
                    "tool": tool_name,
                    "saved_fixes": result["total_saved"],
                    "detail": f"Saved AI remediation steps for {result['saved_count']} finding(s)",
                }

            return json.dumps({"error": f"Unknown tool '{tool_name}'"}), {"tool": tool_name, "error": True}
        except ValidationError as exc:
            err = {"error": f"Validation failed for {tool_name}: {exc.errors()}"}
            return json.dumps(err), {"tool": tool_name, "error": True}
