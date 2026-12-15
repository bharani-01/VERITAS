"""Final AI executive report + countermeasures (streaming agentic tool loop, fail-open)."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import (
    GROQ_API_KEY,
    GROQ_MODEL,
    OPENROUTER_API_KEY,
    OPENROUTER_FREE_MODELS,
    OPENROUTER_REPORT_MODEL,
    OPENROUTER_TOOL_FREE_MODELS,
    reload_env,
)
from app.services.ai_tools import ScanFindingToolbox, sanitize_vendor_text
from app.services.engines.normalize import NormalizedFinding

logger = logging.getLogger(__name__)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

_STREAM_CONNECT_TIMEOUT = 8.0
_STREAM_READ_TIMEOUT = 32.0
_TURN_WALL_TIMEOUT = 45.0
_TOTAL_WALL_TIMEOUT = 100.0
_MAP_WALL_TIMEOUT = 15.0
_LARGE_SCAN_THRESHOLD = 150
_MAX_TOOL_TURNS = 5
_MAX_CONTINUATIONS = 2
_OPENROUTER_MAX_TOKENS = 6000
_STREAM_FLUSH_INTERVAL = 0.045
_STREAM_FLUSH_CHARS = 18

AiEventCallback = Callable[[dict[str, Any]], None]


def _openrouter_candidates(*, for_tools: bool = False) -> list[str]:
    explicit = (os.getenv("OPENROUTER_REPORT_MODEL") or "").strip()
    pool = OPENROUTER_TOOL_FREE_MODELS if for_tools else OPENROUTER_FREE_MODELS
    candidates: list[str] = []
    if explicit and (not for_tools or explicit != "openrouter/free"):
        candidates.append(explicit)
    for mid in (OPENROUTER_REPORT_MODEL, *pool):
        if not mid or mid in candidates:
            continue
        if for_tools and mid == "openrouter/free":
            continue
        candidates.append(mid)
    if not candidates and pool:
        candidates.extend(pool)
    return candidates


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
            _openrouter_candidates(for_tools=False),
            {
                "Authorization": f"Bearer {or_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": public_url,
                "X-Title": "VERITAS",
            },
        )
    return None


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


def _emit(on_event: AiEventCallback | None, payload: dict[str, Any]) -> None:
    if not on_event:
        return
    try:
        on_event(payload)
    except Exception as exc:
        logger.debug("AI event callback failed: %s", exc)


class _SafeMarkdownStreamer:
    """Buffers accidental JSON/<tool_call> prefixes and partial vendor words before emitting live deltas."""

    def __init__(self, emit_delta: Callable[[str, bool], None]) -> None:
        self._emit_delta = emit_delta
        self._raw = ""
        self._emitted_sanitized = ""
        self._pending_chars = 0
        self._last_flush = time.monotonic()
        self._suppressed_json_or_xml = False

    def feed(self, piece: str) -> None:
        if not piece:
            return
        self._raw += piece
        self._pending_chars += len(piece)

        stripped = self._raw.lstrip()
        if not stripped:
            return
        if stripped.startswith("{") or stripped.startswith("<tool_call") or stripped.startswith("```json"):
            self._suppressed_json_or_xml = True
            return
        if stripped.startswith("```") and "\n" not in stripped:
            return
        if stripped in {"`", "``", "<"}:
            return

        self._suppressed_json_or_xml = False
        now = time.monotonic()
        if self._pending_chars >= _STREAM_FLUSH_CHARS or (now - self._last_flush) >= _STREAM_FLUSH_INTERVAL:
            self._flush(final=False)

    @property
    def has_visible_output(self) -> bool:
        return bool(self._emitted_sanitized.strip())

    def reset_for_new_turn(self) -> None:
        had_output = bool(self._emitted_sanitized)
        self._raw = ""
        self._emitted_sanitized = ""
        self._pending_chars = 0
        self._suppressed_json_or_xml = False
        if had_output:
            self._emit_delta("", True)

    def _flush(self, *, final: bool) -> None:
        if self._suppressed_json_or_xml and not final:
            return
        sanitized = sanitize_vendor_text(self._raw)
        if final:
            target = sanitized
        else:
            # Keep a tiny word-tail guard so split tokens like "sem" + "grep" sanitize cleanly before transmission.
            cutoff = len(sanitized)
            if sanitized and (sanitized[-1].isalnum() or sanitized[-1] in "-_/"):
                back = 0
                pos = len(sanitized) - 1
                while pos >= 0 and back < 16 and (sanitized[pos].isalnum() or sanitized[pos] in "-_/"):
                    pos -= 1
                    back += 1
                if back < 16:
                    cutoff = pos + 1
            target = sanitized[:cutoff]

        if len(target) > len(self._emitted_sanitized):
            delta = target[len(self._emitted_sanitized) :]
            self._emitted_sanitized = target
            self._pending_chars = 0
            self._last_flush = time.monotonic()
            if delta:
                self._emit_delta(delta, False)

    def finish(self, fallback_toolbox: ScanFindingToolbox | None = None) -> str:
        """Finalize buffered text, unpacking accidental JSON wrapper cleanly if the model emitted one."""
        raw_trimmed = self._raw.strip()
        if self._suppressed_json_or_xml or raw_trimmed.startswith("{"):
            parsed = _parse_json_object(raw_trimmed)
            if parsed and isinstance(parsed.get("summary_markdown"), str):
                fixes = parsed.get("fixes")
                if fallback_toolbox is not None and isinstance(fixes, list):
                    for row in fixes:
                        if not isinstance(row, dict):
                            continue
                        try:
                            idx = int(row.get("i"))
                        except (TypeError, ValueError):
                            continue
                        steps = row.get("steps")
                        if 0 <= idx < fallback_toolbox.total_findings and isinstance(steps, list) and steps:
                            cleaned = [sanitize_vendor_text(str(s))[:400] for s in steps[:8] if str(s).strip()]
                            if cleaned:
                                fallback_toolbox.countermeasures[idx] = cleaned
                                nf = fallback_toolbox.ranked[idx]
                                nf.raw = {**(nf.raw or {}), "ai_fix_steps": cleaned}
                clean_md = sanitize_vendor_text(parsed["summary_markdown"].strip())[:20000]
                if clean_md:
                    self._emitted_sanitized = clean_md
                    self._emit_delta(clean_md, True)
                    return clean_md

        # Strip accidental surrounding ```markdown fences if model added them at the end.
        clean_raw = self._raw.strip()
        if clean_raw.startswith("```markdown") or clean_raw.startswith("```md"):
            clean_raw = re.sub(r"^```(?:markdown|md)?\s*\r?\n?", "", clean_raw, flags=re.I)
            clean_raw = re.sub(r"\r?\n?```\s*$", "", clean_raw)
            self._raw = clean_raw
            final_clean = sanitize_vendor_text(clean_raw)[:20000]
            if final_clean != self._emitted_sanitized:
                self._emitted_sanitized = final_clean
                self._emit_delta(final_clean, True)
            return final_clean

        self._flush(final=True)
        return sanitize_vendor_text(self._raw.strip())[:20000]


@dataclass
class _TurnResult:
    http_status: int = 200
    used_model: str | None = None
    text: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    finish_reason: str | None = None
    error_text: str | None = None
    timed_out: bool = False


def _stream_single_turn(
    client: httpx.Client,
    *,
    url: str,
    headers: dict[str, str],
    body_json: dict[str, Any],
    turn_deadline: float,
    on_text_piece: Callable[[str], None] | None = None,
    on_reasoning_seen: Callable[[], None] | None = None,
) -> _TurnResult:
    """Execute one streaming (SSE) or JSON completion turn against an OpenAI-compatible endpoint."""
    attempt_body = dict(body_json)
    attempt_body["stream"] = True

    for retry in range(2):
        with client.stream("POST", url, headers=headers, json=attempt_body) as resp:
            if resp.status_code == 400 and retry == 0:
                err_bytes = resp.read()
                err_text = err_bytes.decode("utf-8", errors="replace")
                err_low = err_text.lower()
                patched = dict(attempt_body)
                changed = False
                for key in ("reasoning", "parallel_tool_calls", "response_format"):
                    if key in err_low and key in patched:
                        patched.pop(key, None)
                        changed = True
                if changed:
                    attempt_body = patched
                    continue
                return _TurnResult(http_status=400, error_text=err_text[:400])

            if resp.status_code >= 400:
                err_bytes = resp.read()
                return _TurnResult(
                    http_status=resp.status_code,
                    error_text=err_bytes.decode("utf-8", errors="replace")[:400],
                )

            ctype = (resp.headers.get("content-type") or "").lower()
            if "application/json" in ctype and "text/event-stream" not in ctype:
                raw_json = json.loads(resp.read().decode("utf-8", errors="replace"))
                msg = (((raw_json.get("choices") or [{}])[0]).get("message") or {})
                content = msg.get("content") or ""
                if isinstance(content, str) and content and on_text_piece:
                    on_text_piece(content)
                tcs = msg.get("tool_calls") or []
                return _TurnResult(
                    http_status=200,
                    used_model=raw_json.get("model"),
                    text=content if isinstance(content, str) else "",
                    tool_calls=tcs if isinstance(tcs, list) else [],
                    finish_reason=(raw_json.get("choices") or [{}])[0].get("finish_reason"),
                )

            text_parts: list[str] = []
            tool_acc: dict[int, dict[str, Any]] = {}
            used_model: str | None = None
            finish_reason: str | None = None
            reasoning_notified = False

            for raw_line in resp.iter_lines():
                if time.monotonic() > turn_deadline:
                    return _TurnResult(
                        http_status=408,
                        used_model=used_model,
                        text="".join(text_parts),
                        timed_out=True,
                        error_text="Stream turn timed out",
                    )

                line = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, bytes) else str(raw_line)
                line = line.strip()
                # OpenRouter emits blank lines and `: OPENROUTER PROCESSING` SSE comments while queueing free routes.
                if not line or line.startswith(":"):
                    continue
                if not line.startswith("data:"):
                    continue

                data_str = line[5:].lstrip()
                if data_str == "[DONE]":
                    break

                try:
                    chunk = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                if not isinstance(chunk, dict):
                    continue

                if "error" in chunk and isinstance(chunk["error"], dict):
                    err_obj = chunk["error"]
                    code = int(err_obj.get("code") or 502) if str(err_obj.get("code") or "").isdigit() else 502
                    return _TurnResult(
                        http_status=code,
                        used_model=used_model,
                        text="".join(text_parts),
                        error_text=str(err_obj.get("message") or err_obj)[:300],
                    )

                if chunk.get("model"):
                    used_model = str(chunk["model"])

                choices = chunk.get("choices") or []
                if not choices:
                    continue
                first = choices[0] if isinstance(choices[0], dict) else {}
                if first.get("finish_reason"):
                    finish_reason = str(first["finish_reason"])

                delta = first.get("delta")
                if not isinstance(delta, dict):
                    delta = first.get("message") if isinstance(first.get("message"), dict) else {}

                if (
                    delta.get("reasoning") or delta.get("reasoning_content") or delta.get("reasoning_details")
                ) and not reasoning_notified:
                    reasoning_notified = True
                    if on_reasoning_seen:
                        on_reasoning_seen()

                piece = delta.get("content")
                if isinstance(piece, str) and piece:
                    text_parts.append(piece)
                    if on_text_piece and not tool_acc:
                        on_text_piece(piece)

                tc_list = delta.get("tool_calls")
                if isinstance(tc_list, list):
                    for tc in tc_list:
                        if not isinstance(tc, dict):
                            continue
                        idx = int(tc.get("index", 0) or 0)
                        entry = tool_acc.setdefault(
                            idx,
                            {
                                "id": f"call_{idx}",
                                "type": "function",
                                "function": {"name": "", "arguments": ""},
                            },
                        )
                        if tc.get("id"):
                            entry["id"] = str(tc["id"])
                        fn = tc.get("function") or {}
                        if isinstance(fn, dict):
                            if fn.get("name"):
                                entry["function"]["name"] += str(fn["name"])
                            if fn.get("arguments"):
                                entry["function"]["arguments"] += str(fn["arguments"])

            ordered_calls = [tool_acc[k] for k in sorted(tool_acc.keys()) if tool_acc[k]["function"]["name"]]
            return _TurnResult(
                http_status=200,
                used_model=used_model,
                text="".join(text_parts),
                tool_calls=ordered_calls,
                finish_reason=finish_reason,
            )

    return _TurnResult(http_status=500, error_text="Unexpected retry exit")


def _run_large_scan_map_phase(
    toolbox: ScanFindingToolbox,
    *,
    provider_name: str,
    endpoint_url: str,
    headers: dict[str, str],
    candidates: list[str],
    deadline: float,
    on_event: AiEventCallback | None,
) -> None:
    """Summarize >150-finding batches in parallel so 100% of findings fit cleanly into the synthesis pass."""
    batches = toolbox.build_map_batches(max_batches=3)
    if not batches or (deadline - time.monotonic()) < 18.0:
        return

    _emit(
        on_event,
        {
            "event": "status",
            "stage": "map_clusters",
            "detail": f"Summarizing {toolbox.total_findings} findings across {len(batches)} clusters…",
            "total_findings": toolbox.total_findings,
        },
    )

    map_model = candidates[0]
    timeout = httpx.Timeout(connect=6.0, read=12.0, write=8.0, pool=6.0)

    def _summarize_batch(idx_batch: tuple[int, list[dict[str, Any]]]) -> str | None:
        batch_idx, rows = idx_batch
        body = {
            "model": map_model,
            "temperature": 0.1,
            "max_tokens": 420,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Summarize this batch of security findings into concise bullet points (max 220 words): "
                        "group recurring patterns, cite top finding IDs (e.g. F1), affected paths, CWEs/CVEs, and severity counts. "
                        "Refer only to VERITAS security layers, never third-party scanner names."
                    ),
                },
                {"role": "user", "content": json.dumps({"batch": batch_idx + 1, "findings": rows}, ensure_ascii=False)},
            ],
        }
        if provider_name == "openrouter":
            body["reasoning"] = {"effort": "low"}
        try:
            with httpx.Client(timeout=timeout) as client:
                turn_res = _stream_single_turn(
                    client,
                    url=endpoint_url,
                    headers=headers,
                    body_json=body,
                    turn_deadline=min(deadline - 5.0, time.monotonic() + _MAP_WALL_TIMEOUT),
                )
            if turn_res.http_status == 200 and turn_res.text.strip():
                return sanitize_vendor_text(turn_res.text.strip())
        except Exception:
            return None
        return None

    digests: list[str] = []
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    try:
        futures = [pool.submit(_summarize_batch, item) for item in enumerate(batches)]
        for fut in concurrent.futures.as_completed(futures, timeout=min(_MAP_WALL_TIMEOUT, max(4.0, deadline - time.monotonic() - 12.0))):
            try:
                res = fut.result()
                if res:
                    digests.append(res)
            except Exception as exc:
                logger.debug("AI batch digest skipped: %s", exc)
    except Exception as exc:
        logger.debug("AI batch executor timed out or failed: %s", exc)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    toolbox.map_digests = digests


def _continue_if_truncated(
    client: httpx.Client,
    *,
    provider_name: str,
    endpoint_url: str,
    headers: dict[str, str],
    candidate: str,
    messages: list[dict[str, Any]],
    last_result: _TurnResult,
    streamer: _SafeMarkdownStreamer,
    deadline: float,
    on_event: AiEventCallback | None,
    tool_schemas: list[dict[str, Any]] | None = None,
) -> _TurnResult:
    """Automatically continue generation if a reasoning/content turn hits finish_reason=='length'."""
    cur_res = last_result
    cont_messages = list(messages)
    for cont_idx in range(_MAX_CONTINUATIONS):
        if cur_res.finish_reason != "length":
            break
        remaining = deadline - time.monotonic()
        if remaining <= 5.0:
            break
        _emit(
            on_event,
            {
                "event": "status",
                "stage": "streaming",
                "detail": f"Completing final report sections ({cont_idx + 1}/{_MAX_CONTINUATIONS})…",
            },
        )
        tail_preview = (cur_res.text or "")[-120:]
        cont_messages.append({"role": "assistant", "content": cur_res.text or ""})
        cont_messages.append(
            {
                "role": "user",
                "content": (
                    f"Your previous output stopped mid-sentence because it hit the token limit right after:\n"
                    f"`{tail_preview}`\n\n"
                    "Continue seamlessly from the EXACT next character (do NOT repeat headings or earlier text) "
                    "and concisely complete the remaining Markdown sections."
                ),
            }
        )
        cont_body: dict[str, Any] = {
            "model": candidate,
            "temperature": 0.2,
            "messages": cont_messages,
        }
        if tool_schemas:
            cont_body["tools"] = tool_schemas
            cont_body["tool_choice"] = "none"
        if provider_name == "openrouter":
            cont_body["reasoning"] = {"effort": "low"}
            cont_body["max_tokens"] = _OPENROUTER_MAX_TOKENS
        next_res = _stream_single_turn(
            client,
            url=endpoint_url,
            headers=headers,
            body_json=cont_body,
            turn_deadline=min(deadline, time.monotonic() + min(_TURN_WALL_TIMEOUT, remaining)),
            on_text_piece=streamer.feed,
        )
        if next_res.http_status >= 400 or next_res.timed_out or not next_res.text.strip():
            break
        cur_res = next_res
    return cur_res


def _stream_plain_fallback(
    toolbox: ScanFindingToolbox,
    *,
    provider_name: str,
    endpoint_url: str,
    headers: dict[str, str],
    candidates: list[str],
    deadline: float,
    on_event: AiEventCallback | None,
) -> tuple[str | None, str | None, int | None, str | None]:
    """Single-turn non-tool Markdown streaming pass when tool-capable routes are unavailable or exhausted."""
    overview = toolbox.overview_stats()
    clusters = toolbox.cluster_digests(max_clusters=15)
    sample_page = toolbox.list_findings_page(
        # Inspect top 25 priority findings deterministically so report cites exact concrete IDs/files.
        __import__("app.services.ai_tools", fromlist=["ListFindingsArgs"]).ListFindingsArgs(offset=0, limit=25)
    )
    system = (
        "You are a principal security engineer writing a VERITAS scan report. "
        "Output ONLY clean GitHub-Flavored Markdown starting directly with '# VERITAS Scan Executive Summary' "
        "(no JSON wrapper, no surrounding markdown fences). "
        "Include sections: Threat Intelligence & Exploit Exposure, Critical & High-Risk Issues, "
        "Themes Across All Security Layers, and Prioritized Remediation Roadmap ('- **P1 ...**', '- **P2 ...**'). "
        "Cover ALL severity tiers and clusters from the metrics provided (250-500 words). "
        "Never mention any third-party scanner, tool, or AI vendor names; refer only to VERITAS analysis layers."
    )
    user_payload = json.dumps(
        {
            "overview_stats": overview,
            "all_repository_clusters": clusters,
            "top_priority_findings": sample_page["items"],
        },
        ensure_ascii=False,
    )

    last_code: int | None = None
    last_error: str | None = None
    http_timeout = httpx.Timeout(connect=_STREAM_CONNECT_TIMEOUT, read=_STREAM_READ_TIMEOUT, write=10.0, pool=8.0)

    for candidate in candidates:
        remaining = deadline - time.monotonic()
        if remaining <= 2.5:
            break
        streamer = _SafeMarkdownStreamer(
            lambda chunk, reset: _emit(
                on_event,
                {"event": "delta", "chunk": chunk, "reset": reset},
            )
        )
        body: dict[str, Any] = {
            "model": candidate,
            "temperature": 0.2,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user_payload}],
        }
        if provider_name == "openrouter":
            body["reasoning"] = {"effort": "low"}
            body["max_tokens"] = _OPENROUTER_MAX_TOKENS

        with httpx.Client(timeout=http_timeout) as client:
            res = _stream_single_turn(
                client,
                url=endpoint_url,
                headers=headers,
                body_json=body,
                turn_deadline=min(deadline, time.monotonic() + min(_TURN_WALL_TIMEOUT, remaining)),
                on_text_piece=streamer.feed,
                on_reasoning_seen=lambda: _emit(
                    on_event,
                    {
                        "event": "status",
                        "stage": "streaming",
                        "detail": "Synthesizing executive findings and fixes…",
                    },
                ),
            )
            if res.http_status == 200 and res.text.strip() and res.finish_reason == "length":
                res = _continue_if_truncated(
                    client,
                    provider_name=provider_name,
                    endpoint_url=endpoint_url,
                    headers=headers,
                    candidate=candidate,
                    messages=body["messages"],
                    last_result=res,
                    streamer=streamer,
                    deadline=deadline,
                    on_event=on_event,
                )

        if res.http_status == 200 and res.text.strip():
            final_md = streamer.finish(toolbox)
            if final_md:
                return final_md, res.used_model or candidate, None, None

        streamer.reset_for_new_turn()
        last_code = res.http_status
        last_error = res.error_text

    return None, None, last_code, last_error


def generate_final_report(
    findings: list[NormalizedFinding],
    *,
    project_name: str,
    target: str,
    intel_summary: dict[str, Any] | None = None,
    on_event: AiEventCallback | None = None,
) -> dict[str, Any]:
    """Generate an executive report covering all findings with token streaming and tool calls. Never raises."""
    provider = _provider()
    if not provider:
        return {"status": "skipped_no_key", "report_markdown": None, "countermeasures": {}}

    provider_name, endpoint_url, base_models, headers = provider

    if not findings:
        md = (
            f"# VERITAS Scan Executive Summary\n\n"
            f"**Project:** {project_name}\n**Target:** {target}\n\n"
            f"No vulnerabilities or policy violations were reported across active security layers.\n"
        )
        _emit(on_event, {"event": "status", "stage": "done", "detail": "Clean scan — summary ready"})
        _emit(on_event, {"event": "delta", "chunk": md, "reset": True})
        return {
            "status": "ok_empty",
            "report_markdown": md,
            "countermeasures": {},
            "model": base_models[0],
            "provider": provider_name,
            "findings_in_report": 0,
            "inspected_findings": 0,
        }

    toolbox = ScanFindingToolbox(
        findings,
        project_name=project_name,
        target=target,
        intel_summary=intel_summary,
    )
    overview = toolbox.overview_stats()
    deadline = time.monotonic() + _TOTAL_WALL_TIMEOUT

    if provider_name == "openrouter":
        tool_candidates = _openrouter_candidates(for_tools=True)
        fallback_candidates = _openrouter_candidates(for_tools=False)
    else:
        tool_candidates = list(base_models)
        fallback_candidates = list(base_models)

    _emit(
        on_event,
        {
            "event": "status",
            "stage": "analyzing",
            "detail": f"Preparing AI investigation across {toolbox.total_findings} findings…",
            "total_findings": toolbox.total_findings,
        },
    )

    if toolbox.total_findings > _LARGE_SCAN_THRESHOLD:
        _run_large_scan_map_phase(
            toolbox,
            provider_name=provider_name,
            endpoint_url=endpoint_url,
            headers=headers,
            candidates=fallback_candidates,
            deadline=deadline,
            on_event=on_event,
        )

    system_prompt = (
        "You are a principal application & cloud security architect writing an executive VERITAS scan report. "
        "Your goal is to analyze ALL findings in this scan (not just the top few) using the provided tools, "
        "persist concrete 1-6 step fixes via `save_finding_remediations` for the highest-risk findings (up to 10), "
        "and then stream the final report as clean GitHub-Flavored Markdown (NOT JSON, NOT wrapped in code fences).\n\n"
        "Tool workflow:\n"
        "1. Review `overview_stats` carefully — all severity, layer, hotspot, and KEV/EPSS totals in your report MUST match it exactly.\n"
        "2. Call `list_findings_page` (you may call multiple offsets in parallel in one turn, or inspect cluster digests via "
        "`get_cluster_digests` for medium/low patterns) so you cover every security layer and finding tier.\n"
        "3. Optionally call `get_finding_detail` on critical/KEV finding IDs for code context.\n"
        "4. Call `save_finding_remediations` once with actionable step-by-step remediations for up to the top 10 highest-priority findings.\n"
        "5. Output ONLY concise, complete GitHub-Flavored Markdown (target ~400-650 words so every section finishes cleanly) "
        "starting with `# VERITAS Scan Executive Summary` and `##` sections: "
        "Active Exploits & Threat Intelligence (when KEV/EPSS/dedup exist), Priority Risk Breakdown, "
        "Coverage Across Security Layers & File Hotspots, and Prioritized Fix Roadmap (`- **P1 ...**`, `- **P2 ...**`). "
        "Summarize patterns cleanly rather than listing every individual finding one-by-one. "
        "Never cite third-party scanner, tool, or AI model vendor names; refer only to VERITAS analysis layers."
    )

    initial_context: dict[str, Any] = {
        "overview_stats": overview,
        "cluster_digests": toolbox.cluster_digests(max_clusters=12),
    }
    if toolbox.map_digests:
        initial_context["batch_map_summaries"] = toolbox.map_digests

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": json.dumps(initial_context, ensure_ascii=False)},
    ]

    tool_schemas = ScanFindingToolbox.tool_schemas()
    http_timeout = httpx.Timeout(connect=_STREAM_CONNECT_TIMEOUT, read=_STREAM_READ_TIMEOUT, write=10.0, pool=8.0)

    used_model = tool_candidates[0] if tool_candidates else base_models[0]
    last_status = "failed_open"
    last_code: int | None = None
    last_error: str | None = None
    report_markdown: str | None = None

    streamer = _SafeMarkdownStreamer(
        lambda chunk, reset: _emit(on_event, {"event": "delta", "chunk": chunk, "reset": reset})
    )

    try:
        candidate_idx = 0
        turn = 0
        with httpx.Client(timeout=http_timeout) as client:
            while turn <= _MAX_TOOL_TURNS and candidate_idx < len(tool_candidates):
                remaining = deadline - time.monotonic()
                if remaining <= 2.5:
                    last_status = "failed_timeout"
                    break

                candidate = tool_candidates[candidate_idx]
                used_model = candidate
                allow_tools = turn < _MAX_TOOL_TURNS

                body: dict[str, Any] = {
                    "model": candidate,
                    "temperature": 0.2,
                    "messages": messages,
                }
                if allow_tools:
                    body["tools"] = tool_schemas
                    body["tool_choice"] = "auto"
                else:
                    body["tools"] = tool_schemas
                    body["tool_choice"] = "none"

                if provider_name == "openrouter":
                    body["reasoning"] = {"effort": "low"}
                    body["max_tokens"] = _OPENROUTER_MAX_TOKENS

                if not allow_tools:
                    _emit(
                        on_event,
                        {
                            "event": "status",
                            "stage": "streaming",
                            "detail": "Streaming executive security report…",
                            "inspected": len(toolbox.inspected_ids),
                            "total_findings": toolbox.total_findings,
                        },
                    )

                stream_announced = False

                def _on_piece(piece: str) -> None:
                    nonlocal stream_announced
                    streamer.feed(piece)
                    if not stream_announced and streamer.has_visible_output:
                        stream_announced = True
                        _emit(
                            on_event,
                            {
                                "event": "status",
                                "stage": "streaming",
                                "detail": "Streaming executive security report…",
                                "inspected": len(toolbox.inspected_ids),
                                "total_findings": toolbox.total_findings,
                            },
                        )

                res = _stream_single_turn(
                    client,
                    url=endpoint_url,
                    headers=headers,
                    body_json=body,
                    turn_deadline=min(deadline, time.monotonic() + min(_TURN_WALL_TIMEOUT, remaining)),
                    on_text_piece=_on_piece,
                    on_reasoning_seen=lambda: _emit(
                        on_event,
                        {
                            "event": "status",
                            "stage": "thinking",
                            "detail": "Synthesizing findings across security layers…",
                            "inspected": len(toolbox.inspected_ids),
                            "total_findings": toolbox.total_findings,
                        },
                    ),
                )

                if res.http_status >= 400 or res.timed_out:
                    streamer.reset_for_new_turn()
                    last_status = "failed_timeout" if res.timed_out else "failed_http"
                    last_code = res.http_status
                    last_error = res.error_text
                    logger.warning(
                        "ai report (%s:%s) turn %d error http=%s timeout=%s: %s",
                        provider_name,
                        candidate,
                        turn,
                        res.http_status,
                        res.timed_out,
                        (res.error_text or "")[:160],
                    )
                    candidate_idx += 1
                    if candidate_idx < len(tool_candidates):
                        _emit(
                            on_event,
                            {
                                "event": "status",
                                "stage": "failover",
                                "detail": "Switching AI route for optimal speed…",
                            },
                        )
                    continue

                if res.used_model:
                    used_model = res.used_model

                if res.tool_calls and allow_tools:
                    # Discard any tentative preamble from before tool_calls arrived cleanly.
                    streamer.reset_for_new_turn()
                    messages.append(
                        {
                            "role": "assistant",
                            "content": res.text or "",
                            "tool_calls": res.tool_calls,
                        }
                    )
                    for tc in res.tool_calls[:8]:
                        fn = tc.get("function") or {}
                        t_name = str(fn.get("name") or "")
                        t_args = str(fn.get("arguments") or "{}")
                        tool_output, activity = toolbox.execute_tool(t_name, t_args)
                        if activity.get("detail"):
                            _emit(
                                on_event,
                                {
                                    "event": "status",
                                    "stage": "tool_call",
                                    "tool_name": t_name,
                                    **activity,
                                },
                            )
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": str(tc.get("id") or "call_0"),
                                "content": tool_output,
                            }
                        )
                    turn += 1
                    if turn == _MAX_TOOL_TURNS:
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    "You have completed tool investigation. Now write ONLY the final "
                                    "GitHub-Flavored Markdown executive security report starting with "
                                    "`# VERITAS Scan Executive Summary`."
                                ),
                            }
                        )
                    continue

                # Final narrative turn completed (auto-continue if token limit cut text mid-sentence).
                if res.finish_reason == "length" and res.text.strip():
                    _continue_if_truncated(
                        client,
                        provider_name=provider_name,
                        endpoint_url=endpoint_url,
                        headers=headers,
                        candidate=candidate,
                        messages=messages,
                        last_result=res,
                        streamer=streamer,
                        deadline=deadline,
                        on_event=on_event,
                        tool_schemas=tool_schemas,
                    )

                final_md = streamer.finish(toolbox)
                if final_md:
                    report_markdown = final_md
                    break

                # Empty final turn -> try next candidate cleanly
                streamer.reset_for_new_turn()
                last_status = "failed_parse"
                candidate_idx += 1

        # Graceful non-tool fallback pass if every tool-capable route failed (e.g., 429 burst or unsupported tools)
        if not report_markdown and (deadline - time.monotonic()) > 4.0:
            _emit(
                on_event,
                {
                    "event": "status",
                    "stage": "fallback",
                    "detail": "Completing executive summary via direct stream…",
                },
            )
            fb_md, fb_model, fb_code, fb_err = _stream_plain_fallback(
                toolbox,
                provider_name=provider_name,
                endpoint_url=endpoint_url,
                headers=headers,
                candidates=fallback_candidates,
                deadline=deadline,
                on_event=on_event,
            )
            if fb_md:
                report_markdown = fb_md
                if fb_model:
                    used_model = fb_model
            else:
                if fb_code is not None:
                    last_code = fb_code
                if fb_err:
                    last_error = fb_err

        if not report_markdown:
            out: dict[str, Any] = {
                "status": last_status,
                "report_markdown": None,
                "countermeasures": toolbox.countermeasures,
            }
            if last_code is not None:
                out["code"] = last_code
            if last_error is not None:
                out["error"] = last_error
            return out

        return {
            "status": "ok",
            "report_markdown": report_markdown,
            "countermeasures": toolbox.countermeasures,
            "model": used_model,
            "provider": provider_name,
            "findings_in_report": toolbox.total_findings,
            "inspected_findings": len(toolbox.inspected_ids),
        }
    except Exception as exc:
        logger.warning("ai report (%s) failed: %s", provider_name, str(exc)[:200])
        return {
            "status": "failed_open",
            "report_markdown": None,
            "countermeasures": toolbox.countermeasures,
            "error": str(exc)[:200],
        }


def generate_scan_ai_summary(
    session: Session,
    scan_id: str,
    *,
    on_event: AiEventCallback | None = None,
) -> dict[str, Any]:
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
                "ai_verdict": row.ai_verdict,
                "ai_rationale": row.ai_rationale,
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
        on_event=on_event,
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
