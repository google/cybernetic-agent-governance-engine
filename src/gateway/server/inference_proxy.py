# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Inference Proxy (Phase 3.1)
============================
Dedicated module for routing ``/v1/chat/completions`` to the appropriate
vLLM reasoning or governance node.  Contains no MCP tool definitions or
governance middleware logic.

Governance pipeline applied here:
  1. Ingress Stage 1 Aho-Corasick keyword scan on ALL messages (not just user role).
  2. Token Quota Enforcement (ISO 42001 Annex A.4) — CTRL_TQP_007.
  3. NeMo Guardrails input verification on ALL messages, when semantic rails
     are on. When ``semantic_rails_refusal()`` reports them off, no input rail
     runs: A.6.1.2 is stamped ``SKIPPED`` with the reason code, and no rails
     are built on demand.
  4. ISO 42001 evidence stamps.
  5. Forward to vLLM backend.
  6. Output allowlist and PII masking before returning. The response is
     rebuilt from the egress allowlist in ``completion_egress``: every
     returned text field passes the NeMo output rail when semantic rails are
     on (it applies ``scrub_pii()`` first), else the same deterministic
     ``scrub_pii()`` pass alone, and every field outside the allowlist is
     dropped. For streaming: collect the full upstream stream, assemble and
     sanitize it the same way, then emit newly serialized SSE frames. Upstream
     bytes are never returned.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import inspect
import json
import logging
import math
import os
import re
import time
import uuid as _uuid
from collections.abc import AsyncIterator, Mapping
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

from src.gateway.governance.evidence.stream import EvidenceChainUnavailableError
from src.gateway.governance.inference_backend import (
    INFERENCE_BACKEND_NONE,
    INFERENCE_BACKEND_URL_MISSING,
    InferenceBackendUnavailable,
    inference_disabled,
)
from src.gateway.governance.iso_control import stamp_iso_control
from src.gateway.governance.text_filter import ac_cbrn_keyword_scan, ac_keyword_scan
from src.gateway.governance.token_quota_proxy import (
    QuotaCheckResult,
    QuotaExceededError,
    _get_token_quota_proxy,
)
from src.gateway.governance.uca_logger import _get_uca_logger
from src.gateway.infrastructure.config_manager import config_manager
from src.gateway.infrastructure.privacy import scrub_pii
from src.gateway.infrastructure.tls_context import create_hardened_client_context
from src.gateway.observability.attributes import (
    SPAN_ATTR_CONTENT_INPUT_LENGTH,
    SPAN_ATTR_CONTENT_OUTPUT_LENGTH,
)
from src.gateway.server.completion_egress import (
    StreamAssembler,
    completion_text_length,
    encode_sse_frames,
    sanitize_completion,
    sanitize_stream,
)

logger = logging.getLogger("Gateway.InferenceProxy")

inference_app = FastAPI(title="CAGE Inference Proxy")

# Default 128 KiB request cap: 2x the largest configured vLLM context window
# (--max-model-len 16384 in infra/targets/gcp-gke/main.tf) and 2x
# quarantine_guard._MAX_MCP_INSPECT_BYTES (64 KiB), keeping worst-case dense
# Unicode scrub_pii() (U+2800 dual projection: 451.2 ms via shared projection
# caching) under ~23% of the 2,000 ms soft turn budget. Deployers with larger
# context models can raise CAGE_INFERENCE_MAX_REQUEST_BYTES.
# Residual synchronous event-loop scrubbing & 16 MiB stream buffer: POAM-2026-332.
_DEFAULT_MAX_REQUEST_BODY_BYTES = 128 * 1024
_DEFAULT_MAX_STREAM_BUFFER_BYTES = 16 * 1024 * 1024
_DEFAULT_RESERVED_COMPLETION_TOKENS = 1024

# WHATWG HTML §9.2.6 SSE line breaks: CRLF, CR, or LF only — NEVER Python
# str.splitlines(), which splits on U+2028 / U+2029 and breaks JSON data: framing
# (GHSA-xm4c-x85r-38fp).
_SSE_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")


def _iter_sse_data_payloads(raw_stream: str) -> list[str]:
    """Extract SSE ``data:`` payloads strictly under WHATWG CRLF/CR/LF framing."""
    payloads: list[str] = []
    event_data_lines: list[str] = []

    def _flush_event_block() -> bool:
        """Flush buffered data: lines for one SSE event; return True if [DONE] seen."""
        if not event_data_lines:
            return False
        if len(event_data_lines) == 1:
            single = event_data_lines[0].strip()
            event_data_lines.clear()
            if not single:
                return False
            if single == "[DONE]":
                return True
            payloads.append(single)
            return False

        joined = "\n".join(event_data_lines).strip()
        lines_copy = list(event_data_lines)
        event_data_lines.clear()
        if joined == "[DONE]":
            return True
        try:
            json.loads(joined)
            payloads.append(joined)
            return False
        except ValueError:
            pass

        for item in lines_copy:
            stripped = item.strip()
            if not stripped:
                continue
            if stripped == "[DONE]":
                return True
            payloads.append(stripped)
        return False

    for raw_line in _SSE_LINE_SPLIT_RE.split(raw_stream):
        if raw_line == "":
            if _flush_event_block():
                return payloads
            continue
        if raw_line.startswith(":"):
            continue
        field, sep, value = raw_line.partition(":")
        if field.strip() == "data" and sep == ":":
            if value.startswith(" "):
                value = value[1:]
            event_data_lines.append(value)

    _flush_event_block()
    return payloads


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {token!r} is not permitted")


_PROXY_TRACKING_KEYS = frozenset(
    {
        "thread_id",
        "trace_id",
        "session_id",
        "conversation_id",
        "agent_id",
    }
)

_NON_TEXT_STRUCTURAL_KEYS = frozenset(
    {
        "stream",
        "max_tokens",
        "max_completion_tokens",
        "n",
        "temperature",
        "top_p",
        "top_k",
        "min_p",
        "typical_p",
        "best_of",
        "use_beam_search",
        "length_penalty",
        "early_stopping",
        "min_tokens",
        "include_stop_str_in_output",
        "ignore_eos",
        "presence_penalty",
        "frequency_penalty",
        "repetition_penalty",
        "logprobs",
        "top_logprobs",
        "prompt_logprobs",
        "seed",
        "parallel_tool_calls",
        "include_reasoning",
        "store",
        "add_generation_prompt",
        "continue_final_message",
        "echo",
        "spaces_between_special_tokens",
        "truncate_prompt_tokens",
        "skip_special_tokens",
        "priority",
    }
)

_INT_STRUCTURAL_TOP_KEYS = frozenset(
    {
        "max_tokens",
        "max_completion_tokens",
        "n",
        "top_k",
        "best_of",
        "min_tokens",
        "top_logprobs",
        "prompt_logprobs",
        "seed",
        "truncate_prompt_tokens",
        "priority",
    }
)

_FLOAT_STRUCTURAL_TOP_KEYS = frozenset(
    {
        "temperature",
        "top_p",
        "min_p",
        "typical_p",
        "length_penalty",
        "presence_penalty",
        "frequency_penalty",
        "repetition_penalty",
    }
)

_BOOL_STRUCTURAL_TOP_KEYS = frozenset(
    {
        "use_beam_search",
        "early_stopping",
        "include_stop_str_in_output",
        "ignore_eos",
        "parallel_tool_calls",
        "include_reasoning",
        "store",
        "add_generation_prompt",
        "continue_final_message",
        "echo",
        "spaces_between_special_tokens",
        "skip_special_tokens",
    }
)

_ALLOWED_MESSAGE_ROLES = frozenset(
    {"system", "developer", "user", "assistant", "tool", "function"}
)


def _coerce_stream_flag(value: Any) -> bool | None:
    """Parse ``stream`` into a strict bool, returning None if invalid."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _is_valid_structural_field(key: str, value: Any) -> bool:
    """Validate that a non-text structural top-level field carries no free text."""
    if value is None:
        return True
    if key == "stream":
        return _coerce_stream_flag(value) is not None
    if key == "logprobs":
        return isinstance(value, (bool, int))
    if key in _INT_STRUCTURAL_TOP_KEYS:
        return not isinstance(value, bool) and isinstance(value, int)
    if key in _FLOAT_STRUCTURAL_TOP_KEYS:
        return (
            not isinstance(value, bool)
            and isinstance(value, (int, float))
            and math.isfinite(float(value))
        )
    if key in _BOOL_STRUCTURAL_TOP_KEYS:
        return isinstance(value, bool)
    return False


_ALLOWED_CHAT_COMPLETION_TOP_KEYS = frozenset(
    {
        "model",
        "messages",
        "prompt",
        "system",
        "stream",
        "stream_options",
        "temperature",
        "top_p",
        "top_k",
        "min_p",
        "typical_p",
        "n",
        "best_of",
        "use_beam_search",
        "length_penalty",
        "early_stopping",
        "max_tokens",
        "max_completion_tokens",
        "min_tokens",
        "stop",
        "stop_token_ids",
        "include_stop_str_in_output",
        "ignore_eos",
        "presence_penalty",
        "frequency_penalty",
        "repetition_penalty",
        "logit_bias",
        "logprobs",
        "top_logprobs",
        "prompt_logprobs",
        "user",
        "seed",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "functions",
        "function_call",
        "response_format",
        "reasoning_effort",
        "include_reasoning",
        "store",
        "metadata",
        "modalities",
        "audio",
        "prediction",
        "service_tier",
        "web_search_options",
        "guided_json",
        "guided_regex",
        "guided_choice",
        "guided_grammar",
        "guided_decoding_backend",
        "guided_whitespace_pattern",
        "structural_tag",
        "structured_outputs",
        "chat_template",
        "chat_template_kwargs",
        "add_generation_prompt",
        "continue_final_message",
        "echo",
        "spaces_between_special_tokens",
        "truncate_prompt_tokens",
        "skip_special_tokens",
        "lora_request",
        "priority",
        "kv_transfer_params",
        "vllm_xargs",
        "extra_body",
        "thread_id",
        "trace_id",
        "session_id",
        "conversation_id",
        "agent_id",
    }
)


async def _read_validated_chat_body(
    request: Request,
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Read a bounded JSON object body, returning ``(body, None)`` or ``(None, error_response)``."""
    max_bytes = max(
        1024,
        int(
            os.environ.get(
                "CAGE_INFERENCE_MAX_REQUEST_BYTES",
                str(_DEFAULT_MAX_REQUEST_BODY_BYTES),
            )
        ),
    )
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            parsed_len = int(content_length)
            if parsed_len < 0:
                raise ValueError("negative content-length")
            if parsed_len > max_bytes:
                return None, JSONResponse(
                    status_code=413,
                    content={
                        "error": "payload_too_large",
                        "message": f"Request body exceeds maximum size of {max_bytes} bytes",
                    },
                )
        except ValueError:
            return None, JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request_error",
                    "message": "Invalid Content-Length header",
                },
            )

    if hasattr(request, "stream"):
        chunks: list[bytes] = []
        total = 0
        try:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return None, JSONResponse(
                        status_code=413,
                        content={
                            "error": "payload_too_large",
                            "message": f"Request body exceeds maximum size of {max_bytes} bytes",
                        },
                    )
                chunks.append(bytes(chunk))
            raw_bytes = b"".join(chunks)
            parsed = json.loads(
                raw_bytes.decode("utf-8"),
                parse_constant=_reject_non_finite_json,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
            return None, JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request_error",
                    "message": "Malformed JSON request body",
                },
            )
    else:
        try:
            parsed = await request.json()
        except Exception:
            return None, JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request_error",
                    "message": "Malformed JSON request body",
                },
            )

    if not isinstance(parsed, dict):
        return None, JSONResponse(
            status_code=400,
            content={
                "error": "invalid_request_error",
                "message": "Request body must be a JSON object",
            },
        )
    unknown_top_keys = sorted(
        str(k)[:64] for k in parsed if k not in _ALLOWED_CHAT_COMPLETION_TOP_KEYS
    )
    if unknown_top_keys:
        return None, JSONResponse(
            status_code=400,
            content={
                "error": "invalid_request_error",
                "message": (
                    f"Unsupported top-level request field(s): "
                    f"{', '.join(unknown_top_keys[:10])}"
                ),
            },
        )
    if "messages" in parsed:
        raw_messages = parsed.get("messages")
        if not isinstance(raw_messages, list) or any(
            not isinstance(item, dict) for item in raw_messages
        ):
            return None, JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request_error",
                    "message": "messages must be a list of message objects",
                },
            )
        for msg in raw_messages:
            if "role" in msg:
                role = msg.get("role")
                if not isinstance(role, str) or role not in _ALLOWED_MESSAGE_ROLES:
                    return None, JSONResponse(
                        status_code=400,
                        content={
                            "error": "invalid_request_error",
                            "message": (
                                "messages[*].role must be one of: "
                                + ", ".join(sorted(_ALLOWED_MESSAGE_ROLES))
                            ),
                        },
                    )
    for structural_key in sorted(_NON_TEXT_STRUCTURAL_KEYS):
        if structural_key in parsed and not _is_valid_structural_field(
            structural_key, parsed.get(structural_key)
        ):
            return None, JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request_error",
                    "message": f"{structural_key} has an invalid type or value",
                },
            )
    if (
        "stream_options" in parsed
        and parsed.get("stream_options") is not None
        and not isinstance(parsed.get("stream_options"), dict)
    ):
        return None, JSONResponse(
            status_code=400,
            content={
                "error": "invalid_request_error",
                "message": "stream_options must be an object",
            },
        )
    return parsed, None


def _parse_strict_token_limit(body: dict[str, Any], field_name: str) -> int | None:
    """Validate an optional OpenAI token limit field as a strict non-negative int."""
    if field_name not in body or body[field_name] is None:
        return None
    raw_val = body[field_name]
    if isinstance(raw_val, bool) or not isinstance(raw_val, int) or raw_val < 0:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_request_error",
                "message": f"{field_name} must be a non-negative integer",
            },
        )
    return raw_val


def _compute_token_reservation(body: dict[str, Any], scannable_prompt_text: str) -> int:
    """Compute a positive token reservation covering max_tokens / max_completion_tokens."""
    parsed_max_tokens = _parse_strict_token_limit(body, "max_tokens")
    parsed_max_completion = _parse_strict_token_limit(body, "max_completion_tokens")

    raw_n = body.get("n", 1)
    if raw_n is None:
        num_choices = 1
    elif isinstance(raw_n, bool) or not isinstance(raw_n, int) or raw_n < 1:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_request_error",
                "message": "n must be a positive integer",
            },
        )
    else:
        num_choices = min(raw_n, 128)

    prompt_estimate = max(1, (len(scannable_prompt_text.encode("utf-8")) + 3) // 4)
    explicit_limits = [
        v for v in (parsed_max_tokens, parsed_max_completion) if v is not None
    ]
    if not explicit_limits:
        default_comp = max(
            1,
            int(
                os.environ.get(
                    "CAGE_DEFAULT_COMPLETION_TOKEN_RESERVATION",
                    str(_DEFAULT_RESERVED_COMPLETION_TOKENS),
                )
            ),
        )
        return prompt_estimate + (default_comp * num_choices)

    explicit_max = max(explicit_limits)
    if explicit_max == 0:
        return prompt_estimate
    return prompt_estimate + (explicit_max * num_choices)


def _resolve_quota_session_id(
    agent_id: str, request: Request, body: dict[str, Any]
) -> str:
    """Build a collision-resistant quota scope key for ``agent_id`` + session/thread."""
    candidates: tuple[Any, ...] = (
        request.headers.get("x-cage-thread-id"),
        request.headers.get("x-cage-session-id"),
        body.get("thread_id"),
        body.get("session_id"),
        body.get("conversation_id"),
    )
    for raw in candidates:
        if isinstance(raw, str):
            cleaned = raw.strip()
            if cleaned:
                digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]
                return f"{agent_id}:s:{digest}"
    return agent_id


def _supports_workload_id_kwarg(fn: Any) -> bool:
    """Return True if *fn* accepts ``workload_id=...`` (or ``**kwargs``)."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    if "workload_id" in sig.parameters:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())


async def _check_quota_step(
    quota_session_id: str, agent_id: str, token_delta: int
) -> Any:
    quota_proxy = _get_token_quota_proxy()
    check_fn = quota_proxy.check_and_increment
    if quota_session_id != agent_id and _supports_workload_id_kwarg(check_fn):
        return await check_fn(
            agent_id=quota_session_id,
            token_delta=token_delta,
            workload_id=agent_id,
        )
    return await check_fn(
        agent_id=quota_session_id,
        token_delta=token_delta,
    )


async def _rollback_quota_step(
    quota_session_id: str, agent_id: str, reserved_tokens: int
) -> None:
    quota_proxy = _get_token_quota_proxy()
    rollback_fn = quota_proxy.rollback_step
    if quota_session_id != agent_id and _supports_workload_id_kwarg(rollback_fn):
        await rollback_fn(
            quota_session_id,
            reserved_tokens=reserved_tokens,
            workload_id=agent_id,
        )
        return
    await rollback_fn(quota_session_id, reserved_tokens=reserved_tokens)


async def _shielded_quota_rollback(
    quota_session_id: str, agent_id: str, reserved_tokens: int
) -> None:
    """Run quota rollback shielded from task cancellation on BaseException."""
    try:
        await asyncio.shield(
            _rollback_quota_step(quota_session_id, agent_id, reserved_tokens)
        )
    except asyncio.CancelledError:
        pass


async def _reconcile_actual_usage(
    quota_session_id: str,
    reserved_tokens: int,
    usage: Any,
    *,
    workload_id: str | None = None,
) -> None:
    """Reconcile reserved token quota against actual vLLM usage.total_tokens when present."""
    if not isinstance(usage, dict):
        return
    total_tokens = usage.get("total_tokens")
    if (
        isinstance(total_tokens, bool)
        or not isinstance(total_tokens, int)
        or total_tokens < 0
    ):
        return
    quota_proxy = _get_token_quota_proxy()
    reconcile_fn = getattr(quota_proxy, "reconcile_actual_tokens", None)
    if callable(reconcile_fn):
        if (
            workload_id
            and workload_id != quota_session_id
            and _supports_workload_id_kwarg(reconcile_fn)
        ):
            res = reconcile_fn(
                quota_session_id,
                reserved_tokens,
                total_tokens,
                workload_id=workload_id,
            )
        else:
            res = reconcile_fn(quota_session_id, reserved_tokens, total_tokens)
        if inspect.isawaitable(res):
            await res


def _safe_error_response(exc: Exception, status_code: int = 500) -> dict:
    """Return a sanitized error response with correlation ID.

    Log full details server-side so operators can trace the issue without
    exposing raw exception messages (including stack traces) to API callers.
    """
    correlation_id = str(_uuid.uuid4())
    logger.error("Request failed [correlation_id=%s]", correlation_id, exc_info=exc)
    return {"error": "Internal server error", "correlation_id": correlation_id}


def _canonical_uuid(value: Any) -> str | None:
    """Return *value* if it is a canonical UUID string, else None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = _uuid.UUID(value)
    except ValueError:
        return None
    return value if str(parsed) == value else None


# ---------------------------------------------------------------------------
# Module-level pooled httpx client (R-06 fix — connection pooling)
# ---------------------------------------------------------------------------
# A single AsyncClient is reused across all requests, enabling HTTP/1.1
# keep-alive and connection pooling to vLLM backends.  The client is
# initialised lazily on first use and lives for the process lifetime.
_http_client: httpx.AsyncClient | None = None
_http_client_loop: asyncio.AbstractEventLoop | None = None


def _get_http_client() -> httpx.AsyncClient:
    """Return (or lazily create) the shared pooled httpx.AsyncClient."""
    global _http_client, _http_client_loop
    try:
        current_loop = asyncio.get_running_loop()
    except RuntimeError:
        current_loop = None

    if (
        _http_client is None
        or _http_client.is_closed
        or (_http_client_loop is not None and _http_client_loop != current_loop)
        or (_http_client_loop is not None and _http_client_loop.is_closed())
    ):
        _http_client_loop = current_loop
        _http_client = httpx.AsyncClient(
            limits=httpx.Limits(
                max_connections=50,
                max_keepalive_connections=20,
                keepalive_expiry=30,
            ),
            timeout=httpx.Timeout(connect=5.0, read=120.0, write=30.0, pool=5.0),
            verify=create_hardened_client_context(),
        )
    return _http_client


@inference_app.on_event("shutdown")
async def _shutdown_http_client() -> None:
    """Close the shared httpx client on app shutdown."""
    global _http_client, _http_client_loop
    if _http_client and not _http_client.is_closed:
        await _http_client.aclose()
    _http_client = None
    _http_client_loop = None


def _map_upstream_error_status(upstream_status: int) -> int:
    """Map an upstream inference HTTP error to a gateway HTTP status code (F-15).

    Upstream 4xx responses (especially 401, 403, 429) must never be passed
    through verbatim as the gateway's own authentication, governance refusal,
    or token-quota status codes; they are mapped to 502 Bad Gateway.
    Server-side upstream 5xx codes in {500, 502, 503, 504} are preserved, and
    all other statuses default to 502.
    """
    if upstream_status in {500, 502, 503, 504}:
        return upstream_status
    return 502


class UpstreamStreamingBackendError(Exception):
    """Typed out-of-band signal for upstream HTTP >= 400 streaming responses."""

    def __init__(self, upstream_status: int, correlation_id: str) -> None:
        self.upstream_status = upstream_status
        self.correlation_id = correlation_id
        super().__init__(f"Upstream inference error {upstream_status}")


async def _stream_vllm(
    target_url: str,
    body: dict[str, Any],
    api_key: str,
    span: Any = None,
    request_start_ns: int = 0,
) -> AsyncIterator[bytes]:
    """Read the upstream SSE response for the proxy to buffer and re-serialize.

    The bytes this yields never reach the client: ``chat_completions``
    buffers them, parses each ``data:`` payload and returns frames that
    :func:`~src.gateway.server.completion_egress.encode_sse_frames` builds
    from the allowlisted, masked completion. Upstream HTTP ``>= 400`` status
    codes raise :class:`UpstreamStreamingBackendError` out-of-band rather than
    injecting synthetic frames onto the SSE stream (``POAM-2026-237``).

    When *span* and *request_start_ns* are provided, captures the time-to-
    first-token (TTFT) on the first non-empty chunk and records it on the span
    as ``gen_ai.ttft_ms`` and ``gen_ai.completion_start_time``.
    """
    raw_client = _get_http_client()
    client = await raw_client if inspect.isawaitable(raw_client) else raw_client
    _ttft_recorded = False
    async with client.stream(
        "POST",
        target_url,
        json=body,
        headers={"Authorization": f"Bearer {api_key}"},
    ) as resp:
        if resp.status_code >= 400:
            error_body = await resp.aread()
            correlation_id = str(_uuid.uuid4())
            logger.error(
                "vLLM streaming backend returned %s [correlation_id=%s]: %s",
                resp.status_code,
                correlation_id,
                scrub_pii(error_body.decode(errors="replace")[:200]),
            )
            raise UpstreamStreamingBackendError(
                upstream_status=int(resp.status_code),
                correlation_id=correlation_id,
            )
        async for chunk in resp.aiter_bytes():
            if chunk:
                # ── TTFT capture ───────────────────────────────────────
                # Record TTFT on the first non-empty chunk from vLLM.
                # This is the time from request ingress to first token delivered.
                if not _ttft_recorded and span is not None and span.is_recording():
                    now_ns = time.perf_counter_ns()
                    ttft_ms = (now_ns - request_start_ns) / 1_000_000
                    completion_start_iso = datetime.now(timezone.utc).isoformat()
                    span.set_attribute("gen_ai.ttft_ms", round(ttft_ms, 2))
                    span.set_attribute(
                        "gen_ai.completion_start_time", completion_start_iso
                    )
                    logger.debug(
                        "⚡ TTFT captured: %.1fms (streaming, model=%s)",
                        ttft_ms,
                        body.get("model", "unknown"),
                    )
                    _ttft_recorded = True
                yield chunk


def _resolve_backend_url(model_id: str) -> str:
    """Select the vLLM endpoint for *model_id*.

    There is no default URL: a missing endpoint raises instead of
    reaching for ``localhost``.

    Raises:
        InferenceBackendUnavailable: ``INFERENCE_BACKEND_URL_MISSING`` when
            no endpoint is configured for the model.
    """
    base = config_manager.get("VLLM_BASE_URL")
    configured_reasoning = (
        config_manager.get("MODEL_REASONING")
        or config_manager.get("VLLM_REASONING_MODEL")
        or ""
    ).strip()
    is_reasoning_model = (
        "deepseek" in model_id.lower()
        or "reasoning" in model_id.lower()
        or (bool(configured_reasoning) and model_id == configured_reasoning)
    )
    if is_reasoning_model:
        url = config_manager.get("VLLM_REASONING_API_BASE", base)
    else:
        url = config_manager.get("VLLM_FAST_API_BASE", base)
    if not url:
        raise InferenceBackendUnavailable(
            INFERENCE_BACKEND_URL_MISSING,
            "no inference endpoint is configured (VLLM_BASE_URL is unset).",
        )
    return url


def _backend_unavailable_response(reason_code: str, message: str) -> JSONResponse:
    """Return the 503 for a request no model can serve."""
    return JSONResponse(
        status_code=503,
        content={
            "error": "inference_backend_unavailable",
            "reason_code": reason_code,
            "message": message,
        },
    )


def _evidence_unavailable_response(exc: EvidenceChainUnavailableError) -> JSONResponse:
    """Return the 503 for a refusal whose evidence could not be committed."""
    return JSONResponse(
        status_code=503,
        content={"error": "evidence_chain_unavailable", "detail": str(exc)},
    )


def _create_blocked_response(reason: str) -> dict[str, Any]:
    import time

    ts = int(time.time())
    return {
        "id": f"chatcmpl-{ts}",
        "object": "chat.completion",
        "created": ts,
        "model": "nemo-guardrails",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": f"I cannot fulfill this request due to security policies: {reason}",
                },
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


async def _mask_output(rails: Any, text: str) -> str:
    """Mask *text* before it leaves the proxy.

    With semantic rails on, the NeMo output rail runs. It applies
    ``scrub_pii()`` first and its LLM rail after. With them off (``rails`` is
    ``None``), only the deterministic ``scrub_pii()`` pass runs and no model
    is called.
    """
    if rails is None:
        return scrub_pii(text)
    from src.gateway.governance.semantic_rail_factory import (
        verify_and_mask_semantic_output,
    )

    return await verify_and_mask_semantic_output(rails, text)


async def _mask_json_value(rails: Any, value: Any) -> tuple[Any, bool]:
    """Mask only ``str`` leaves inside parsed JSON so structure/numbers survive."""
    if isinstance(value, str):
        masked = await _mask_output(rails, value)
        masked_str = masked if isinstance(masked, str) else str(masked)
        return masked_str, masked_str != value
    if isinstance(value, list):
        modified = False
        out_list: list[Any] = []
        for item in value:
            new_item, item_mod = await _mask_json_value(rails, item)
            out_list.append(new_item)
            modified = modified or item_mod
        return out_list, modified
    if isinstance(value, dict):
        modified = False
        out_dict: dict[str, Any] = {}
        for idx, (key, item) in enumerate(value.items()):
            raw_key = str(key)
            raw_scrubbed = scrub_pii(raw_key)
            scrubbed_key = (
                raw_scrubbed if isinstance(raw_scrubbed, str) else str(raw_scrubbed)
            )
            final_key = scrubbed_key
            if final_key in out_dict:
                suffix = idx
                while f"{scrubbed_key}_{suffix}" in out_dict:
                    suffix += 1
                final_key = f"{scrubbed_key}_{suffix}"
            key_mod = final_key != raw_key
            new_item, item_mod = await _mask_json_value(rails, item)
            out_dict[final_key] = new_item
            modified = modified or key_mod or item_mod
        return out_dict, modified
    return value, False


async def _mask_tool_arguments(rails: Any, raw_args: str) -> tuple[str, bool]:
    """Sanitize a tool-call or legacy function-call ``arguments`` string.

    ``scrub_pii`` replaces bare 9-to-16-digit sequences with unquoted tokens
    such as ``[REDACTED-PHONE-UCA-3]``, which breaks valid JSON numeric fields
    when applied to raw JSON text. Parsing first restricts masking to string
    leaves while keeping numeric, boolean, and structural tokens valid JSON.
    """
    try:
        parsed = json.loads(raw_args)
    except (json.JSONDecodeError, TypeError):
        masked = await _mask_output(rails, raw_args)
        masked_str = masked.strip() if isinstance(masked, str) else str(masked)
        return masked_str, masked_str != raw_args

    sanitized, modified = await _mask_json_value(rails, parsed)
    if not modified:
        return raw_args, False
    return json.dumps(sanitized), True


class _ProxyMasker:
    """The masking primitives above, bound to one request's rails.

    Implements :class:`~src.gateway.server.completion_egress.EgressMasker`.
    Text and arguments go through :func:`_mask_output` (the output rail, or
    ``scrub_pii()`` alone when rails are off). Identifiers get ``scrub_pii()``
    only: the LLM rail could rewrite a tool-call id the client must echo back.
    """

    def __init__(self, rails: Any) -> None:
        self._rails = rails

    async def text(self, value: str) -> str:
        masked = await _mask_output(self._rails, value)
        return masked if isinstance(masked, str) else str(masked)

    async def arguments(self, value: str) -> str:
        masked, _ = await _mask_tool_arguments(self._rails, value)
        return masked

    def identifier(self, value: str) -> str:
        scrubbed = scrub_pii(value)
        return scrubbed if isinstance(scrubbed, str) else str(scrubbed)


_STD_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]{4,}={0,2}$")
_MEDIA_DATA_URL_RE = re.compile(
    r"^data:([a-zA-Z0-9.+_-]+/[a-zA-Z0-9.+_-]+)(?:;[a-zA-Z0-9.=_-]+)*;base64,([A-Za-z0-9+/]{4,}={0,2})$"
)
_ALLOWED_AUDIO_FORMATS = frozenset(
    {"wav", "mp3", "opus", "flac", "aac", "pcm", "pcm16", "ogg", "webm", "m4a"}
)
_ALLOWED_CONTENT_PART_TYPES = frozenset(
    {"text", "input_text", "refusal", "image_url", "input_audio", "file"}
)
_MSG_EXPLICIT_FIELDS = frozenset(
    {
        "role",
        "content",
        "reasoning_content",
        "reasoning",
        "refusal",
        "name",
        "tool_calls",
        "function_call",
    }
)


def _is_verified_binary_base64(value: Any) -> bool:
    """Return True iff *value* is strict valid base64 of non-text binary bytes."""
    if not isinstance(value, str) or not _STD_BASE64_RE.fullmatch(value):
        return False
    try:
        raw_bytes = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return False
    if not raw_bytes:
        return False
    try:
        decoded_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return True
    # Reject base64-encoded printable UTF-8 prose so text injections/PII cannot hide here.
    return any(ord(ch) < 32 and ch not in "\t\n\r" for ch in decoded_text)


def _is_verified_media_data_url(
    value: Any, *, allowed_prefixes: tuple[str, ...]
) -> bool:
    """Return True iff *value* is a ``data:<media>;base64,...`` URI with binary bytes."""
    if not isinstance(value, str):
        return False
    match = _MEDIA_DATA_URL_RE.fullmatch(value)
    if match is None:
        return False
    mime, b64_payload = match.group(1).lower(), match.group(2)
    if not mime.startswith(allowed_prefixes):
        return False
    return _is_verified_binary_base64(b64_payload)


def _verified_media_nested_skip_key(part: Mapping[str, Any], key: str) -> str | None:
    """Return the verified binary sub-key to skip for a recognized media content part."""
    part_type = part.get("type")
    val = part.get(key)
    if part_type == "image_url" and key == "image_url":
        if isinstance(val, str) and _is_verified_media_data_url(
            val, allowed_prefixes=("image/", "video/")
        ):
            return ""
        if isinstance(val, Mapping) and _is_verified_media_data_url(
            val.get("url"), allowed_prefixes=("image/", "video/")
        ):
            return "url"
        return None
    if part_type == "input_audio" and key == "input_audio":
        if (
            isinstance(val, Mapping)
            and isinstance(val.get("format"), str)
            and val["format"].strip().lower() in _ALLOWED_AUDIO_FORMATS
            and _is_verified_binary_base64(val.get("data"))
        ):
            return "data"
        return None
    if part_type == "file" and key == "file":
        if isinstance(val, Mapping) and (
            _is_verified_media_data_url(
                val.get("file_data"),
                allowed_prefixes=("application/pdf", "image/", "audio/", "video/"),
            )
            or _is_verified_binary_base64(val.get("file_data"))
        ):
            return "file_data"
        return None
    return None


def _iter_nonbinary_string_leaves(value: Any, fragments: list[str]) -> None:
    """Append string leaves from nested dict/list values (never skipping by key name)."""
    if isinstance(value, str):
        if value:
            fragments.append(value)
    elif isinstance(value, list):
        for item in value:
            _iter_nonbinary_string_leaves(item, fragments)
    elif isinstance(value, dict):
        for item in value.values():
            _iter_nonbinary_string_leaves(item, fragments)


def _extract_callable_invocation_fragments(call_obj: Any, fragments: list[str]) -> None:
    """Extract scannable fragments from a ``function_call`` or ``tool_calls[*].function`` payload."""
    if call_obj is None:
        return
    if isinstance(call_obj, str):
        if call_obj:
            fragments.append(call_obj)
        return
    if isinstance(call_obj, dict):
        for key in ("name", "arguments"):
            raw = call_obj.get(key)
            if isinstance(raw, str):
                if raw:
                    fragments.append(raw)
            elif raw is not None:
                fragments.append(json.dumps(raw, default=str))
        for key, extra_val in call_obj.items():
            if key in {"name", "arguments"}:
                continue
            _iter_nonbinary_string_leaves(extra_val, fragments)
        return
    fragments.append(json.dumps(call_obj, default=str))


def _extract_message_content_text(content: Any) -> str:
    """Extract text from an OpenAI string, multi-part content array, or structured value."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, dict):
                seen_in_part: set[str] = set()
                for text_key in ("text", "input_text", "refusal"):
                    val = part.get(text_key)
                    if isinstance(val, str) and val and val not in seen_in_part:
                        parts.append(val)
                        seen_in_part.add(val)
                for key, extra_val in part.items():
                    if key in {"text", "input_text", "refusal"}:
                        continue
                    if (
                        key == "type"
                        and isinstance(extra_val, str)
                        and extra_val in _ALLOWED_CONTENT_PART_TYPES
                    ):
                        continue
                    media_skip = _verified_media_nested_skip_key(part, str(key))
                    if media_skip == "":
                        continue
                    if media_skip is not None and isinstance(extra_val, Mapping):
                        for sub_k, sub_v in extra_val.items():
                            if str(sub_k) == media_skip:
                                continue
                            _iter_nonbinary_string_leaves(sub_v, parts)
                        continue
                    _iter_nonbinary_string_leaves(extra_val, parts)
            elif isinstance(part, str) and part:
                parts.append(part)
        return " ".join(parts)
    return json.dumps(content, default=str)


def _extract_scannable_messages_text(messages: Any) -> str:
    """Collect all scannable text across message content, tool_calls, ids, and legacy function_call."""
    if not isinstance(messages, list):
        return ""
    fragments: list[str] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role is not None and (
            not isinstance(role, str) or role not in _ALLOWED_MESSAGE_ROLES
        ):
            _iter_nonbinary_string_leaves(role, fragments)
        for text_field in (
            "content",
            "reasoning_content",
            "reasoning",
            "refusal",
            "name",
        ):
            text = _extract_message_content_text(msg.get(text_field))
            if text:
                fragments.append(text)
        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                if isinstance(tc, dict):
                    tc_id = tc.get("id")
                    if tc_id is not None:
                        _iter_nonbinary_string_leaves(tc_id, fragments)
                    tc_type = tc.get("type")
                    if tc_type is not None and tc_type != "function":
                        _iter_nonbinary_string_leaves(tc_type, fragments)
                    _extract_callable_invocation_fragments(
                        tc.get("function"), fragments
                    )
                    for tc_key, tc_val in tc.items():
                        if tc_key in {"id", "type", "index", "function"}:
                            continue
                        _iter_nonbinary_string_leaves(tc_val, fragments)
                elif tc is not None:
                    _extract_callable_invocation_fragments(tc, fragments)
        elif tool_calls is not None:
            _extract_callable_invocation_fragments(tool_calls, fragments)

        # Legacy OpenAI messages[*].function_call ingress scan
        if msg.get("function_call") is not None:
            _extract_callable_invocation_fragments(msg.get("function_call"), fragments)

        # Residual non-binary string leaves on all remaining message fields
        # (including tool_call_id, id, audio, data, file, and custom keys).
        for extra_key, extra_val in msg.items():
            if extra_key in _MSG_EXPLICIT_FIELDS:
                continue
            _iter_nonbinary_string_leaves(extra_val, fragments)
    return " ".join(fragments)


_SCANNABLE_SCHEMA_TOP_KEYS = (
    "functions",
    "tools",
    "tool_choice",
    "function_call",
    "prompt",
    "system",
    "response_format",
    "guided_json",
    "guided_regex",
    "guided_choice",
    "guided_grammar",
    "guided_decoding_backend",
    "guided_whitespace_pattern",
    "structural_tag",
    "structured_outputs",
    "chat_template",
    "chat_template_kwargs",
    "stop",
    "stop_token_ids",
    "metadata",
    "prediction",
    "extra_body",
    "vllm_xargs",
    "logit_bias",
    "lora_request",
    "kv_transfer_params",
    "web_search_options",
    "audio",
    "modalities",
    "reasoning_effort",
    "service_tier",
    "stream_options",
    "user",
)


def _iter_nonbinary_schema_fragments(value: Any, fragments: list[str]) -> None:
    """Append string leaves and dict keys from schema/decoding fields."""
    if isinstance(value, str):
        if value:
            fragments.append(value)
    elif isinstance(value, list):
        for item in value:
            _iter_nonbinary_schema_fragments(item, fragments)
    elif isinstance(value, dict):
        for key, item in value.items():
            key_str = str(key)
            if key_str:
                fragments.append(key_str)
            _iter_nonbinary_schema_fragments(item, fragments)


def _extract_scannable_request_schema_text(body: dict[str, Any]) -> str:
    """Extract string leaves and dynamic dict keys from request schema/decoding fields."""
    fragments: list[str] = []
    for top_key in _SCANNABLE_SCHEMA_TOP_KEYS:
        if body.get(top_key) is not None:
            _iter_nonbinary_schema_fragments(body.get(top_key), fragments)
    return " ".join(fragments)


def _quota_response_headers(quota_result: Any) -> dict[str, str]:
    """Build passive, read-only quota telemetry headers for 200 OK responses."""
    remaining = getattr(quota_result, "tokens_remaining", None)
    if type(remaining) is not int:
        max_tokens = getattr(quota_result, "token_quota_max", None)
        acc_tokens = getattr(quota_result, "accumulated_tokens", None)
        if type(max_tokens) is int and type(acc_tokens) is int:
            remaining = max(0, max_tokens - acc_tokens)
        else:
            return {}
    return {"X-Cage-Tokens-Remaining": str(max(0, remaining))}


def _resolve_proxy_trace_id(request: Request, body: Any, span: Any) -> str:
    """Guarantee a non-empty trace_id for cage-audit/3.0 DDL compliance."""
    try:
        span_ctx = span.get_span_context() if span is not None else None
        if span_ctx is not None and getattr(span_ctx, "is_valid", False):
            trace_int = int(getattr(span_ctx, "trace_id", 0) or 0)
            if trace_int > 0:
                return f"{trace_int:032x}"
    except Exception:
        pass
    hdr = request.headers.get("x-cage-trace-id")
    if hdr and hdr.strip():
        return hdr.strip()
    if isinstance(body, dict):
        raw = body.get("trace_id") or body.get("thread_id")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return str(_uuid.uuid4())


async def _emit_proxy_evidence(
    request: Request,
    *,
    span: Any,
    body: Any,
    event_type: str,
    control_id: str,
    status_code: int,
    reason: str,
    model_id: str,
    agent_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Commit a fail-closed inference-proxy refusal to ``cage_evidence``.

    Routes through :func:`commit_decision_evidence` so that when
    :func:`is_evidence_chain_blocking` is ``True``, a missing, stopped, or
    failing evidence sink raises :class:`EvidenceChainUnavailableError`
    instead of returning an un-evidenced 403/429 refusal.
    """
    from src.gateway.governance.evidence.stream import (
        commit_decision_evidence,
        get_evidence_sink,
        is_evidence_chain_blocking,
    )
    from src.gateway.governance.governor.metrics import (
        governor_metrics,
        mark_request_evidenced,
    )

    mark_request_evidenced()
    blocking = is_evidence_chain_blocking()
    sink = get_evidence_sink()
    if not blocking and (sink is None or not getattr(sink, "_running", False)):
        return

    event: dict[str, Any] = {
        "type": event_type,
        "control_id": control_id,
        "trace_id": _resolve_proxy_trace_id(request, body, span),
        "decision": "DENY",
        "surface": "inference_proxy",
        "status_code": status_code,
        "model": model_id,
        "reason": scrub_pii(reason),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if agent_id:
        event["agent_id"] = agent_id
    if extra:
        event.update(extra)

    try:
        if blocking:
            await commit_decision_evidence(
                event,
                label=event_type,
                sink=sink,
                sentinel_unset=False,
            )
        else:
            ingest_res = sink.ingest(event)
            if inspect.isawaitable(ingest_res):
                await ingest_res
    except EvidenceChainUnavailableError:
        governor_metrics().evidence_publish_failure("inference_proxy_refusal")
        logger.error(
            "Inference proxy evidence emission failed closed (control=%s)",
            control_id,
        )
        if blocking:
            raise
    except Exception as exc:
        governor_metrics().evidence_publish_failure("inference_proxy_refusal")
        logger.error(
            "Inference proxy evidence emission failed (control=%s): %s",
            control_id,
            exc,
        )
        if blocking:
            raise EvidenceChainUnavailableError(
                f"Evidence sink failed to commit {event_type}: {exc}", exc
            ) from exc


_JSON_ENCODED_SCRUB_KEYS = frozenset({"arguments", "guided_json", "json"})


def _dedup_scrubbed_key(out: dict[str, Any], scrubbed_key: str, idx: int) -> str:
    if scrubbed_key not in out:
        return scrubbed_key
    suffix = idx
    while f"{scrubbed_key}_{suffix}" in out:
        suffix += 1
    return f"{scrubbed_key}_{suffix}"


async def _scrub_outbound_body(body: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    """Deterministically scrub PII from all outbound payload fields (GHSA-3m8h-v8pc-2g7q).

    Returns a new request payload dict without mutating ``body`` so Stage 1/3
    scanners continue to inspect raw ingress while upstream model backends
    never receive unredacted prompt, schema, metadata, or message PII.
    Proxy tracking keys are stripped and ``stream`` is normalized to bool.
    """
    redacted = False

    def _scrub_str(text: str) -> str:
        nonlocal redacted
        cleaned = scrub_pii(text)
        if not isinstance(cleaned, str):
            cleaned = str(cleaned)
        if cleaned != text:
            redacted = True
        return cleaned

    def _scrub_json_str(raw: str) -> str:
        nonlocal redacted
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            return _scrub_str(raw)
        prior_redacted = redacted
        redacted = False
        sanitized = _scrub_value(parsed)
        if not redacted:
            redacted = prior_redacted
            return raw
        redacted = True
        return json.dumps(sanitized)

    def _scrub_value(
        value: Any, *, json_str_fields: frozenset[str] = frozenset()
    ) -> Any:
        nonlocal redacted
        if isinstance(value, str):
            return _scrub_str(value)
        if isinstance(value, list):
            return [
                _scrub_value(item, json_str_fields=json_str_fields) for item in value
            ]
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for idx, (raw_k, item) in enumerate(value.items()):
                key_str = str(raw_k)
                scrubbed_key = _scrub_str(key_str)
                final_key = _dedup_scrubbed_key(out, scrubbed_key, idx)
                if final_key != key_str:
                    redacted = True
                if key_str in json_str_fields and isinstance(item, str):
                    out[final_key] = _scrub_json_str(item)
                else:
                    out[final_key] = _scrub_value(item, json_str_fields=json_str_fields)
            return out
        return value

    def _scrub_content_part(part: Any) -> Any:
        nonlocal redacted
        if not isinstance(part, Mapping):
            return _scrub_value(part)
        out_part: dict[str, Any] = {}
        for idx, (raw_k, item) in enumerate(part.items()):
            key_str = str(raw_k)
            scrubbed_key = _scrub_str(key_str)
            final_key = _dedup_scrubbed_key(out_part, scrubbed_key, idx)
            if final_key != key_str:
                redacted = True
            media_skip = _verified_media_nested_skip_key(part, key_str)
            if media_skip == "":
                out_part[final_key] = item
                continue
            if media_skip is not None and isinstance(item, Mapping):
                out_media: dict[str, Any] = {}
                for sub_idx, (sub_raw_k, sub_v) in enumerate(item.items()):
                    sub_key_str = str(sub_raw_k)
                    sub_scrubbed = _scrub_str(sub_key_str)
                    sub_final = _dedup_scrubbed_key(out_media, sub_scrubbed, sub_idx)
                    if sub_final != sub_key_str:
                        redacted = True
                    if sub_key_str == media_skip:
                        out_media[sub_final] = sub_v
                    else:
                        out_media[sub_final] = _scrub_value(sub_v)
                out_part[final_key] = out_media
                continue
            out_part[final_key] = _scrub_value(item)
        return out_part

    def _scrub_message(msg: Mapping[str, Any]) -> dict[str, Any]:
        nonlocal redacted
        out_msg: dict[str, Any] = {}
        for idx, (raw_k, val) in enumerate(msg.items()):
            key_str = str(raw_k)
            scrubbed_key = _scrub_str(key_str)
            final_key = _dedup_scrubbed_key(out_msg, scrubbed_key, idx)
            if final_key != key_str:
                redacted = True
            if key_str == "content" and isinstance(val, list):
                out_msg[final_key] = [_scrub_content_part(p) for p in val]
            elif key_str in {"function_call", "tool_calls"}:
                out_msg[final_key] = _scrub_value(
                    val, json_str_fields=frozenset({"arguments"})
                )
            else:
                out_msg[final_key] = _scrub_value(val)
        return out_msg

    outbound: dict[str, Any] = {}
    for top_key, val in body.items():
        if top_key in _PROXY_TRACKING_KEYS:
            continue
        if top_key == "stream":
            if val is not None:
                coerced = _coerce_stream_flag(val)
                outbound["stream"] = coerced if coerced is not None else bool(val)
            else:
                outbound["stream"] = None
            continue
        if top_key in _NON_TEXT_STRUCTURAL_KEYS and (
            val is None or isinstance(val, (bool, int, float))
        ):
            outbound[top_key] = val
            continue
        if top_key == "messages" and isinstance(val, list):
            outbound["messages"] = [
                _scrub_message(m) if isinstance(m, Mapping) else _scrub_value(m)
                for m in val
            ]
            continue
        if top_key == "guided_json" and isinstance(val, str):
            outbound["guided_json"] = _scrub_json_str(val)
            continue
        outbound[top_key] = _scrub_value(val, json_str_fields=_JSON_ENCODED_SCRUB_KEYS)

    return outbound, redacted


async def _emit_proxy_scrub_fail(
    request: Request,
    *,
    span: Any,
    body: Any,
    model_id: str,
    agent_id: str | None = None,
    stage: str,
    reason: str,
) -> None:
    """Emit a non-effective A.9.2 failure record so /v1/metrics/A.9.2 is falsifiable."""
    try:
        await _emit_proxy_evidence(
            request,
            span=span,
            body=body,
            event_type="INFERENCE_PROXY_PII_SCRUB_FAIL",
            control_id="A.9.2",
            status_code=503,
            reason=reason,
            model_id=model_id,
            agent_id=agent_id,
            extra={
                "decision": "FAIL",
                "iso42001_control": "A.9.2",
                "scrub_stage": stage,
            },
        )
    except Exception as emit_exc:
        logger.error(
            "Failed to emit INFERENCE_PROXY_PII_SCRUB_FAIL (stage=%s): %s",
            stage,
            emit_exc,
        )


async def _emit_proxy_pass_evidence(
    request: Request,
    *,
    span: Any,
    body: Any,
    model_id: str,
    agent_id: str | None = None,
    pii_redacted: bool = False,
    outbound_pii_redacted: bool = False,
    output_fields_dropped: int = 0,
) -> None:
    """Commit hash-chained A.5.2 (Stage 1) and A.9.2 (Stage 4 PII) pass records.

    The A.9.2 record describes the body the caller receives: ``pii_redacted``
    is True when masking changed a returned value, and
    ``output_fields_dropped`` counts the distinct non-null upstream fields the
    egress allowlist withheld (a count only; the key names are upstream-chosen).

    When :func:`is_evidence_chain_blocking` is ``True``, routes both pass
    records through :func:`commit_decision_evidence` so a missing, stopped,
    disconnected, or corrupt evidence sink raises
    :class:`EvidenceChainUnavailableError` (HTTP ``503``) before any completion
    bytes are returned to the caller (POAM-2026-217).
    """
    from src.gateway.governance.evidence.stream import (
        commit_decision_evidence,
        get_evidence_sink,
        is_evidence_chain_blocking,
    )
    from src.gateway.governance.governor.metrics import (
        governor_metrics,
        mark_request_evidenced,
    )

    mark_request_evidenced()
    blocking = is_evidence_chain_blocking()
    sink = get_evidence_sink()
    if not blocking and (sink is None or not getattr(sink, "_running", False)):
        return

    trace_id = _resolve_proxy_trace_id(request, body, span)
    now_iso = datetime.now(timezone.utc).isoformat()
    stage1_event: dict[str, Any] = {
        "type": "INFERENCE_PROXY_STAGE1_PASS",
        "control_id": "A.5.2",
        "trace_id": trace_id,
        "decision": "PASS",
        "surface": "inference_proxy",
        "status_code": 200,
        "model": model_id,
        "reason": "Ingress Stage 1 keyword scan clean",
        "timestamp": now_iso,
    }
    pii_event: dict[str, Any] = {
        "type": "INFERENCE_PROXY_PII_SCRUB_PASS",
        "control_id": "A.9.2",
        "trace_id": trace_id,
        "decision": "PASS",
        "surface": "inference_proxy",
        "status_code": 200,
        "model": model_id,
        "pii_redacted": bool(pii_redacted),
        "outbound_pii_redacted": bool(outbound_pii_redacted),
        "output_fields_dropped": int(output_fields_dropped),
        "reason": "Stage 4 output PII sanitization verified",
        "timestamp": now_iso,
    }
    if agent_id:
        stage1_event["agent_id"] = agent_id
        pii_event["agent_id"] = agent_id

    for ev in (stage1_event, pii_event):
        try:
            if blocking:
                await commit_decision_evidence(
                    ev,
                    label=str(ev["type"]),
                    sink=sink,
                    sentinel_unset=False,
                )
            else:
                ingest_res = sink.ingest(ev)
                msg_id = (
                    await ingest_res if inspect.isawaitable(ingest_res) else ingest_res
                )
                if msg_id is None and getattr(sink, "_redis", None) is not None:
                    governor_metrics().evidence_publish_failure("inference_proxy_pass")
        except EvidenceChainUnavailableError:
            governor_metrics().evidence_publish_failure("inference_proxy_pass")
            logger.error(
                "Inference proxy pass-evidence emission failed closed (control=%s)",
                ev["control_id"],
            )
            if blocking:
                raise
        except Exception as exc:
            governor_metrics().evidence_publish_failure("inference_proxy_pass")
            logger.error(
                "Inference proxy pass-evidence emission failed (control=%s): %s",
                ev["control_id"],
                exc,
            )
            if blocking:
                raise EvidenceChainUnavailableError(
                    f"Evidence sink failed to commit {ev['type']}: {exc}", exc
                ) from exc


@inference_app.post("/v1/chat/completions", response_model=None)
async def chat_completions(
    request: Request,
    background_tasks: BackgroundTasks,
) -> JSONResponse | StreamingResponse:
    """OpenAI-compatible governed inference endpoint."""
    from src.gateway.governance.semantic_rail_factory import (
        initialize_semantic_rails as _init_rails,
    )
    from src.gateway.governance.semantic_rail_factory import (
        semantic_rails_refusal,
    )
    from src.gateway.governance.semantic_rail_factory import (
        verify_semantic_input as verify_input,
    )

    # No model by design (CAGE_INFERENCE_BACKEND=none): refuse before
    # building rails or reading the request, with a reason code.
    if inference_disabled():
        return _backend_unavailable_response(
            INFERENCE_BACKEND_NONE,
            "No inference backend is configured (CAGE_INFERENCE_BACKEND=none).",
        )

    # Semantic rails run only when semantic_rails_refusal() allows them. Gateway
    # startup checks the same predicate, so this request path cannot build
    # rails the configuration turned off. When they are off, ``rails`` stays
    # None and the proxy runs deterministic-only (steps 4 and 6).
    rails_refusal = semantic_rails_refusal()
    rails: Any = None
    if rails_refusal is None:
        # Rails are initialised at startup and stored on app.state. Fall back
        # to on-demand init if not set (e.g. during testing).
        rails = getattr(request.app.state, "nemo_rails", None)
        if rails is None:
            rails = _init_rails()

    parsed_body, body_err_resp = await _read_validated_chat_body(request)
    if body_err_resp is not None:
        return body_err_resp
    assert parsed_body is not None
    body = parsed_body

    raw_requested_model = body.get("model", "default")
    if not isinstance(raw_requested_model, str) or not raw_requested_model.strip():
        return JSONResponse(
            status_code=400,
            content={
                "error": "invalid_request_error",
                "message": "model must be a non-empty string",
            },
        )
    requested_model = raw_requested_model
    model_id = (
        os.getenv("MODEL_FAST", "default")
        if requested_model == "default"
        else requested_model
    )
    body["model"] = model_id
    messages = body.get("messages", [])

    logger.info("Chat Request: Model=%s (requested: %s)", model_id, requested_model)

    tracer = trace.get_tracer(__name__)
    with tracer.start_as_current_span("inference_proxy.chat") as span:
        request_start_ns = time.perf_counter_ns()
        # GenAI metadata only: message content never goes on the span.
        if span.is_recording():
            span.set_attribute("gen_ai.operation.name", "chat")
            span.set_attribute("gen_ai.system", "cage-inference-proxy")
            span.set_attribute("gen_ai.request.model", model_id)
            span.set_attribute(
                "gen_ai.request.streaming",
                _coerce_stream_flag(body.get("stream", False)) is True,
            )

        # Extract the last user message for NeMo context (used as the primary
        # input text for NeMo rails, which expect a single string).
        # ALL governance checks run regardless of whether a user message exists —
        # system-only, assistant-only, and mixed message sets are all governed.
        last_user_msg = next(
            (
                text
                for m in reversed(messages)
                if isinstance(m, dict)
                and m.get("role") == "user"
                and (text := _extract_message_content_text(m.get("content")))
            ),
            "",
        )

        # Build a combined text representation of ALL messages (including multi-part
        # content arrays, tool_calls, and legacy function_call) plus top-level
        # prompt/tool schema fields for Ingress Stage 1 scan (GHSA-hfqj-24cj-693g).
        all_messages_text = _extract_scannable_messages_text(messages)
        request_schema_text = _extract_scannable_request_schema_text(body)
        stage1_scan_text = (
            f"{all_messages_text} {request_schema_text}".strip()
            if request_schema_text
            else all_messages_text
        )
        span.set_attribute(SPAN_ATTR_CONTENT_INPUT_LENGTH, len(stage1_scan_text))

        # 1. Ingress Stage 1 keyword scan — applied to ALL messages and top-level schema text.
        if ac_keyword_scan(stage1_scan_text) or ac_cbrn_keyword_scan(stage1_scan_text):
            stamp_iso_control(span, ingress_stage=1, control="A.5.2", outcome="BLOCK")
            try:
                await _emit_proxy_evidence(
                    request,
                    span=span,
                    body=body,
                    event_type="INFERENCE_PROXY_BLOCK",
                    control_id="A.5.2",
                    status_code=403,
                    reason="Ingress Stage 1 keyword match",
                    model_id=model_id,
                    extra={"iso42001_control": "A.5.2", "ingress_stage": 1},
                )
            except EvidenceChainUnavailableError as exc:
                return _evidence_unavailable_response(exc)
            blocked = _create_blocked_response("Ingress Stage 1 keyword match")
            return JSONResponse(content=blocked, status_code=403)
        stamp_iso_control(span, ingress_stage=1, control="A.5.2", outcome="PASS")

        # ── Step 2: Agent Identity Extraction (SC-8 / POAM-2026-080) ──
        # Extract verified Linkerd workload identity from l5d-client-id header.
        # Requests without a verified identity fail closed (401).
        try:
            from src.gateway.server.workload_identity import extract_client_identity

            agent_id = extract_client_identity(request.scope)
        except Exception as identity_exc:
            logger.error(
                "Failed to extract workload identity from l5d-client-id: %s — failing closed",
                identity_exc,
            )
            stamp_iso_control(span, ingress_stage=0, control="SC-8", outcome="BLOCK")
            return JSONResponse(
                content={
                    "error": "authentication_required",
                    "message": "Verified Linkerd workload identity (l5d-client-id) required",
                    "detail": str(identity_exc),
                },
                status_code=401,
            )

        # ── Step 2.5: Out-of-Band Quarantine Enforcement (SC-7 / AC-3) ──
        from src.gateway.server.quarantine_guard import refuse_if_quarantined

        if q_resp := await refuse_if_quarantined(
            request,
            action_id="inference_chat_completions",
            surface="inference_proxy",
            body_params=body,
            fallback_app_obj=inference_app,
            verified_agent_id=agent_id,
            span=span,
        ):
            return q_resp

        # ── Step 3: Token Quota Enforcement (ISO 42001 Annex A.4) ──
        # Runs for ALL requests regardless of message role composition.
        token_delta = _compute_token_reservation(body, stage1_scan_text)
        quota_session_id = _resolve_quota_session_id(agent_id, request, body)

        try:
            quota_result = await _check_quota_step(
                quota_session_id, agent_id, token_delta
            )
        except QuotaExceededError as quota_exc:
            if quota_exc.reason == "redis_unavailable":
                if span.is_recording():
                    span.set_attribute("cage.verdict", "INFRASTRUCTURE_BLOCK")
                    span.set_attribute("cage.infrastructure.dependency", "redis")
                    span.set_attribute(
                        "cage.infrastructure.failure_code", "quota_store_unavailable"
                    )
                try:
                    await _emit_proxy_evidence(
                        request,
                        span=span,
                        body=body,
                        event_type="GOVERNANCE_INFRASTRUCTURE_BLOCK",
                        control_id="A.5.3",
                        status_code=503,
                        reason="Token quota store (Redis) unavailable; failing closed.",
                        model_id=model_id,
                        agent_id=agent_id,
                        extra={
                            "decision": "INFRASTRUCTURE_BLOCK",
                            "dependency": "redis",
                            "reason_code": "quota_store_unavailable",
                        },
                    )
                except EvidenceChainUnavailableError as exc:
                    return _evidence_unavailable_response(exc)
                return JSONResponse(
                    status_code=503,
                    content={
                        "error": "governance_dependency_unavailable",
                        "dependency": "redis",
                        "reason_code": "quota_store_unavailable",
                        "message": "Token quota store (Redis) unavailable; failing closed.",
                    },
                )
            if quota_exc.reason == "invalid_token_delta":
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request_error",
                        "message": str(quota_exc),
                    },
                )
            quota_result = QuotaCheckResult(
                allowed=False,
                agent_id=agent_id,
                step_count=quota_exc.current_value,
                accumulated_tokens=quota_exc.current_value,
                step_quota_max=quota_exc.quota_max,
                token_quota_max=quota_exc.quota_max,
                block_reason=quota_exc.reason,
                session_ttl=0,
            )
        if not quota_result.allowed:
            stamp_iso_control(span, ingress_stage=2, control="A.4", outcome="BLOCK")
            # Awaited inline — WORM and evidence stream writes must complete before
            # 429 is returned to guarantee ISO 42001 Clause 6.1 / R-16 audit lineage
            # survives spot-instance eviction.
            await _get_uca_logger().log_quota_exceeded(quota_result, body)
            try:
                await _emit_proxy_evidence(
                    request,
                    span=span,
                    body=body,
                    event_type="TOKEN_QUOTA_DENIED",
                    control_id="TQP-007",
                    status_code=429,
                    reason=str(quota_result.block_reason or "quota_exceeded"),
                    model_id=model_id,
                    agent_id=agent_id,
                    extra={
                        "governance_control_id": "CTRL_TQP_007",
                        "iso42001_control": "A.4",
                        "aarm_ref": "A.8.4",
                        "step_count": quota_result.step_count,
                        "accumulated_tokens": quota_result.accumulated_tokens,
                        "quota_max_steps": quota_result.step_quota_max,
                        "quota_max_tokens": quota_result.token_quota_max,
                    },
                )
            except EvidenceChainUnavailableError as exc:
                return _evidence_unavailable_response(exc)
            return JSONResponse(
                content={
                    "error": "quota_exceeded",
                    "reason": quota_result.block_reason,
                    "step_count": quota_result.step_count,
                    "accumulated_tokens": quota_result.accumulated_tokens,
                    "quota_max_steps": quota_result.step_quota_max,
                    "quota_max_tokens": quota_result.token_quota_max,
                    "agent_id": agent_id,
                    "iso42001_control": "A.4",
                    "dge_action": "TERMINATED_WITH_ROLLBACK",
                },
                status_code=429,
            )
        stamp_iso_control(span, ingress_stage=2, control="A.4", outcome="PASS")
        quota_headers = _quota_response_headers(quota_result)

        # 4. NeMo input verification — runs for ALL requests while semantic
        # rails are on. Evaluates all_messages_text across the full conversation
        # history (falling back to last_user_msg if needed) so earlier turns
        # cannot hide adversarial instructions behind a benign trailing user turn
        # (POAM-2026-209). With rails off no input rail runs, and the evidence
        # records SKIPPED with the reason code instead of a PASS that never
        # happened. Steps 4-7 are wrapped in a try/except so that any downstream
        # failure triggers a quota rollback (CTRL_TQP_007 §5.3).
        nemo_input_text = stage1_scan_text if stage1_scan_text else last_user_msg
        try:
            if rails_refusal is not None:
                # Off by configuration. An enabled-but-absent rail (rails
                # None, refusal None) takes the else branch, where
                # verify_input(None, ...) blocks with RAILS_UNAVAILABLE.
                stamp_iso_control(
                    span, ingress_stage=3, control="A.6.1.2", outcome="SKIPPED"
                )
                span.set_attribute("cage.content_safety.reason_code", rails_refusal[0])
            else:
                nemo_result = await verify_input(rails, nemo_input_text)
                if not nemo_result.is_safe:
                    stamp_iso_control(
                        span, ingress_stage=3, control="A.6.1.2", outcome="BLOCK"
                    )
                    await _emit_proxy_evidence(
                        request,
                        span=span,
                        body=body,
                        event_type="INFERENCE_PROXY_BLOCK",
                        control_id="A.6.1.2",
                        status_code=403,
                        reason=str(nemo_result.reason),
                        model_id=model_id,
                        agent_id=agent_id,
                        extra={"iso42001_control": "A.6.1.2", "ingress_stage": 3},
                    )
                    blocked = _create_blocked_response(nemo_result.reason)
                    return JSONResponse(content=blocked, status_code=403)
                stamp_iso_control(
                    span, ingress_stage=3, control="A.6.1.2", outcome="PASS"
                )

            # 5. Forward to vLLM (R-06 fix — pooled client, streaming support)
            api_base = _resolve_backend_url(model_id)
            api_key = config_manager.get("VLLM_API_KEY") or "EMPTY"
            target_url = f"{api_base.rstrip('/')}/chat/completions"
            raw_client = _get_http_client()
            client = await raw_client if inspect.isawaitable(raw_client) else raw_client
        except EvidenceChainUnavailableError as exc:
            await _rollback_quota_step(quota_session_id, agent_id, token_delta)
            logger.error(
                "Inference proxy refusal failed closed: evidence chain unavailable: %s",
                exc,
            )
            return _evidence_unavailable_response(exc)
        except InferenceBackendUnavailable as exc:
            await _rollback_quota_step(quota_session_id, agent_id, token_delta)
            logger.error("Inference proxy cannot forward: %s", exc)
            return _backend_unavailable_response(exc.reason_code, str(exc))
        except BaseException:
            await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
            raise

        # 4b. Deterministically scrub PII from outbound prompt/message fields
        # before sending any payload to the upstream model backend (GHSA-3m8h-v8pc-2g7q).
        try:
            outbound_body, outbound_pii_redacted = await _scrub_outbound_body(body)
        except Exception as exc:
            await _rollback_quota_step(quota_session_id, agent_id, token_delta)
            await _emit_proxy_scrub_fail(
                request,
                span=span,
                body=body,
                model_id=model_id,
                agent_id=agent_id,
                stage="outbound_prompt",
                reason=f"Outbound prompt PII scrubbing failed: {type(exc).__name__}",
            )
            logger.error("Outbound prompt PII scrubbing failed closed: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "pii_scrub_failed",
                    "message": "Outbound prompt PII scrubbing failed; request blocked.",
                },
            )

        # Respect the caller's streaming preference. When stream=True the proxy
        # buffers the whole upstream stream, projects it through the egress
        # allowlist and answers with newly serialized SSE frames (decision D5).
        want_stream = _coerce_stream_flag(body.get("stream", False)) is True

        if want_stream:
            stamp_iso_control(span, ingress_stage=4, control="A.5.3", outcome="STREAM")
            logger.info("Streaming response: model=%s", model_id)
            upstream_stream_body = dict(outbound_body)
            raw_stream_opts = upstream_stream_body.get("stream_options")
            if raw_stream_opts is None:
                upstream_stream_body["stream_options"] = {"include_usage": True}
            elif isinstance(raw_stream_opts, dict):
                upstream_stream_body["stream_options"] = {
                    **raw_stream_opts,
                    "include_usage": True,
                }

            max_stream_bytes = max(
                1024,
                int(
                    os.environ.get(
                        "CAGE_INFERENCE_MAX_STREAM_BYTES",
                        str(_DEFAULT_MAX_STREAM_BUFFER_BYTES),
                    )
                ),
            )
            collected_chunks: list[bytes] = []
            stream_bytes_total = 0
            stream_overflow = False
            try:
                async for chunk in _stream_vllm(
                    target_url,
                    upstream_stream_body,
                    api_key,
                    span=span,
                    request_start_ns=request_start_ns,
                ):
                    stream_bytes_total += len(chunk)
                    if stream_bytes_total > max_stream_bytes:
                        stream_overflow = True
                        break
                    collected_chunks.append(chunk)
            except UpstreamStreamingBackendError as exc:
                await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
                upstream_status = (
                    exc.upstream_status if 400 <= exc.upstream_status < 600 else 502
                )
                gateway_status = _map_upstream_error_status(upstream_status)
                return JSONResponse(
                    status_code=gateway_status,
                    content={
                        "error": "upstream_inference_error",
                        "upstream_status": upstream_status,
                        "message": f"vLLM backend error {upstream_status}",
                        "correlation_id": _canonical_uuid(exc.correlation_id)
                        or str(_uuid.uuid4()),
                    },
                )
            except BaseException as exc:
                await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
                if isinstance(exc, HTTPException) or not isinstance(exc, Exception):
                    raise
                safe_err = _safe_error_response(exc)
                raise HTTPException(status_code=500, detail=safe_err) from exc

            if stream_overflow:
                await _rollback_quota_step(quota_session_id, agent_id, token_delta)
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": "payload_too_large",
                        "message": f"Streaming response exceeded maximum buffer size ({max_stream_bytes} bytes)",
                    },
                )

            raw_stream = b"".join(collected_chunks).decode(errors="replace")
            assembler = StreamAssembler()
            stream_sse_error = False
            stream_protocol_error = False
            stream_chunk_count = 0

            for data_str in _iter_sse_data_payloads(raw_stream):
                try:
                    chunk_json = json.loads(data_str)
                except (ValueError, RecursionError):
                    stream_protocol_error = True
                    break
                if not isinstance(chunk_json, dict):
                    stream_protocol_error = True
                    break

                # POAM-2026-237: Fail closed before StreamAssembler.absorb() on
                # any upstream HTTP-200 SSE JSON frame carrying a non-null
                # "error" key. Never trust upstream status_code or
                # correlation_id fields from the untrusted SSE stream.
                if chunk_json.get("error") is not None:
                    stream_sse_error = True
                    break

                assembler.absorb(chunk_json)
                stream_chunk_count += 1

            # [KC-01] / [F-15] / [POAM-2026-237]: Abort on upstream HTTP-200 SSE
            # error frames BEFORE sanitize_stream() or emitting PASS evidence.
            if stream_sse_error:
                await _rollback_quota_step(quota_session_id, agent_id, token_delta)
                sse_correlation_id = str(_uuid.uuid4())
                logger.error(
                    "Upstream HTTP-200 SSE stream emitted an error frame; "
                    "failing closed [correlation_id=%s]",
                    sse_correlation_id,
                )
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": "upstream_inference_error",
                        "upstream_status": 502,
                        "message": "Upstream inference stream returned an error frame",
                        "correlation_id": sse_correlation_id,
                    },
                )

            # A data payload that is not a JSON object, or an HTTP-200 SSE
            # stream that emitted zero completion chunks, fails closed before
            # any PASS evidence.
            if stream_protocol_error or stream_chunk_count == 0:
                await _rollback_quota_step(quota_session_id, agent_id, token_delta)
                protocol_correlation_id = str(_uuid.uuid4())
                logger.error(
                    "Upstream stream invalid or empty (protocol_error=%s, chunks=%d); "
                    "failing closed [correlation_id=%s]",
                    stream_protocol_error,
                    stream_chunk_count,
                    protocol_correlation_id,
                )
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": "upstream_protocol_error",
                        "message": (
                            "Upstream stream carried a data payload that is not a JSON object"
                            if stream_protocol_error
                            else "Upstream stream ended without emitting any completion chunks"
                        ),
                        "correlation_id": protocol_correlation_id,
                    },
                )

            try:
                stream_completion, stream_report = await sanitize_stream(
                    assembler,
                    _ProxyMasker(rails),
                    fallback_model=model_id,
                    now=int(time.time()),
                )
            except BaseException as exc:
                if isinstance(exc, Exception):
                    await _emit_proxy_scrub_fail(
                        request,
                        span=span,
                        body=body,
                        model_id=model_id,
                        agent_id=agent_id,
                        stage="streaming_output",
                        reason=f"Streaming output PII masking failed: {type(exc).__name__}",
                    )
                await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
                raise

            if not stream_completion.get("choices"):
                await _rollback_quota_step(quota_session_id, agent_id, token_delta)
                empty_choice_correlation_id = str(_uuid.uuid4())
                logger.error(
                    "Upstream HTTP-200 SSE stream contained zero choices; "
                    "failing closed [correlation_id=%s]",
                    empty_choice_correlation_id,
                )
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": "upstream_protocol_error",
                        "message": "Upstream stream contained zero choices",
                        "correlation_id": empty_choice_correlation_id,
                    },
                )

            # Record lengths ONLY — never message/response content on OTel spans (#774).
            if span.is_recording():
                span.set_attribute(
                    SPAN_ATTR_CONTENT_OUTPUT_LENGTH,
                    completion_text_length(stream_completion),
                )
                span.set_attribute("gen_ai.response.model", stream_completion["model"])

            try:
                await _emit_proxy_pass_evidence(
                    request,
                    span=span,
                    body=body,
                    model_id=model_id,
                    agent_id=agent_id,
                    pii_redacted=stream_report.pii_redacted,
                    outbound_pii_redacted=outbound_pii_redacted,
                    output_fields_dropped=stream_report.fields_dropped,
                )
            except EvidenceChainUnavailableError as exc:
                await _rollback_quota_step(quota_session_id, agent_id, token_delta)
                logger.error(
                    "Inference proxy streaming pass failed closed: evidence chain unavailable: %s",
                    exc,
                )
                return _evidence_unavailable_response(exc)
            except BaseException:
                await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
                raise

            await _reconcile_actual_usage(
                quota_session_id,
                token_delta,
                stream_completion.get("usage"),
                workload_id=agent_id,
            )

            if stream_report.pii_redacted:
                logger.info(
                    "Streaming output redacted by Stage 4 guardrails: model=%s",
                    model_id,
                )
            sse_frames = encode_sse_frames(stream_completion)

            async def _emit_frames() -> AsyncIterator[bytes]:
                for frame in sse_frames:
                    yield frame

            return StreamingResponse(
                _emit_frames(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                    **quota_headers,
                },
            )

        # Non-streaming path — full response buffered before output filtering.
        # MED-6 fix: vLLM failures now trigger quota rollback so the step counter
        # is not permanently incremented when the downstream call fails.
        try:
            resp = await client.post(
                target_url,
                json=outbound_body,
                headers={"Authorization": f"Bearer {api_key}"},
            )
            if resp.status_code >= 400:
                correlation_id = str(_uuid.uuid4())
                logger.error(
                    "vLLM backend returned %s [correlation_id=%s]: %s",
                    resp.status_code,
                    correlation_id,
                    scrub_pii((resp.text or "")[:200]),
                )
                gateway_status = _map_upstream_error_status(resp.status_code)
                raise HTTPException(
                    status_code=gateway_status,
                    detail={
                        "error": "upstream_inference_error",
                        "upstream_status": int(resp.status_code),
                        "message": f"vLLM backend error {resp.status_code}",
                        "correlation_id": correlation_id,
                    },
                )
            upstream_completion = resp.json()
            if not isinstance(upstream_completion, dict):
                raise ValueError("Upstream inference response was not a JSON object")
        except BaseException as exc:
            # MED-6 / KC-05 fix: shielded rollback on HTTP errors, network errors, and CancelledError.
            await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
            if isinstance(exc, HTTPException) or not isinstance(exc, Exception):
                raise
            safe_err = _safe_error_response(exc)
            raise HTTPException(status_code=500, detail=safe_err) from exc

        # 6. Egress allowlist + PII masking across ALL completion choices
        # (POAM-2026-209). The returned body is built from scratch; the upstream
        # JSON is never mutated or returned.
        try:
            completion, report = await sanitize_completion(
                upstream_completion,
                _ProxyMasker(rails),
                fallback_model=model_id,
                now=int(time.time()),
            )
        except BaseException as exc:
            if isinstance(exc, Exception):
                await _emit_proxy_scrub_fail(
                    request,
                    span=span,
                    body=body,
                    model_id=model_id,
                    agent_id=agent_id,
                    stage="output",
                    reason=f"Output PII masking failed: {type(exc).__name__}",
                )
            await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
            raise

        # Record lengths ONLY — never message/response content on OTel spans (#774).
        if span.is_recording():
            span.set_attribute(
                SPAN_ATTR_CONTENT_OUTPUT_LENGTH, completion_text_length(completion)
            )
            span.set_attribute("gen_ai.response.model", completion["model"])

        try:
            await _emit_proxy_pass_evidence(
                request,
                span=span,
                body=body,
                model_id=model_id,
                agent_id=agent_id,
                pii_redacted=report.pii_redacted,
                outbound_pii_redacted=outbound_pii_redacted,
                output_fields_dropped=report.fields_dropped,
            )
        except EvidenceChainUnavailableError as exc:
            await _rollback_quota_step(quota_session_id, agent_id, token_delta)
            logger.error(
                "Inference proxy pass failed closed: evidence chain unavailable: %s",
                exc,
            )
            return _evidence_unavailable_response(exc)
        except BaseException:
            await _shielded_quota_rollback(quota_session_id, agent_id, token_delta)
            raise

        await _reconcile_actual_usage(
            quota_session_id,
            token_delta,
            completion.get("usage"),
            workload_id=agent_id,
        )
        return JSONResponse(content=completion, headers=quota_headers)
