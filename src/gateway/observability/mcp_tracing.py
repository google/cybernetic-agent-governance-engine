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
MCP Distributed Tracing: W3C Trace Context Propagation

Extracts W3C traceparent from incoming MCP tool call arguments
and creates child spans linked to the caller's trace. This bridges
the SSE transport gap and produces a seamless Telemetry waterfall.

Client Side: GatewayMCPClient injects {'_otel_carrier': {traceparent: ...}}
Server Side: This module extracts it at the ToolManager level (before
             Pydantic validation strips it), rehydrates the OTel context,
             and wraps every tool execution with a traced span.

Architecture Note:
  The MCP SDK's Tool.run() validates arguments via a Pydantic model derived
  from the original function signature. Extra keys like _otel_carrier are
  silently dropped during model_validate(). Therefore, we MUST intercept
  at ToolManager.call_tool() — before validation — to extract the carrier.
"""

import logging
from collections.abc import Mapping
from typing import Any

from opentelemetry import trace
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from src.gateway.governance.commit_outcome import (
    COMMIT_OUTCOME_SCHEMA,
    CommitOutcome,
    commit_tool_result,
    extract_request_idempotency_key,
    sign_commit_outcome_wire,
)
from src.gateway.governance.execution_idempotency import (
    actuation_attempt_scope,
    enforce_post_dispatch_outcome,
)
from src.gateway.governance.governor.metrics import mark_request_refused
from src.gateway.governance.post_execution_sanitizer import (
    evaluate_post_execution_output,
    extract_tool_output_text,
    scan_tool_response_text,
)
from src.gateway.observability.attributes import SPAN_ATTR_MCP_TOOL_RESULT_LENGTH

logger = logging.getLogger("Gateway.MCP.Tracing")
tracer = trace.get_tracer("mcp.server.tools")
propagator = TraceContextTextMapPropagator()

# CVE-2026-126360 / GHSA-mf5v-w3w3-f6cg defense-in-depth bounds on W3C Trace
# Context carriers (including JSON MCP `_otel_carrier` payloads that can carry
# embedded newlines and arbitrarily long strings).
MAX_TRACEPARENT_LENGTH = 512
MAX_TRACESTATE_LENGTH = 4096


def sanitize_trace_carrier(carrier: Any) -> dict[str, str]:
    """Filter an untrusted trace carrier to bounded, single-line string values."""
    if not isinstance(carrier, Mapping):
        return {}
    clean: dict[str, str] = {}
    for raw_key, raw_val in carrier.items():
        if not isinstance(raw_key, str) or not isinstance(raw_val, str):
            continue
        if "\r" in raw_val or "\n" in raw_val:
            continue
        key_lower = raw_key.lower()
        if key_lower == "traceparent" and len(raw_val) > MAX_TRACEPARENT_LENGTH:
            continue
        if key_lower == "tracestate" and len(raw_val) > MAX_TRACESTATE_LENGTH:
            continue
        clean[raw_key] = raw_val
    return clean


async def sanitize_mcp_tool_response(
    tool_name: str,
    response_text: Any,
    span: Any = None,
    *,
    post_exec_protected: bool = False,
) -> str | None:
    """Compatibility wrapper for post-execution indirect-injection scanning
    (AI 600-1 §2.9, AI600-003).

    Production call sites (``patch_mcp_tools`` below and
    ``mcp_tool_server.execute_tool_endpoint``) invoke
    :func:`evaluate_post_execution_output` instead. This wrapper checks the
    tool response against ``detect_indirect_injection()`` using lightweight
    lightweight kernel imports (avoiding cold-importing FastAPI/middleware on
    the hot ``ToolManager.call_tool`` path) and skips ISO control stamping when
    *span* is non-recording. Stamps ISO 42001 ``A.9.2`` ``BLOCK`` only when
    ``not post_exec_protected`` (POAM-2026-253).

    Returns:
        A violation description string if indirect injection was detected,
        ``None`` if the response is clean.
    """
    violation, _pattern = scan_tool_response_text(
        tool_name,
        response_text,
        span=span,
        post_exec_protected=post_exec_protected,
    )
    return violation


def _build_redacted_call_tool_result(outcome: CommitOutcome) -> Any:
    """Build an MCP ``CallToolResult`` carrying a redacted post-execution outcome."""
    return commit_tool_result(outcome)


async def _sign_mcp_commit_result(
    result: Any,
    *,
    tool_name: str,
    idempotency_key: str | None,
) -> Any:
    """Sign any ``CommitOutcome`` inside an MCP tool result (``CallToolResult`` or 2-tuple)."""
    structured_attr = getattr(result, "structuredContent", None)
    if (
        isinstance(structured_attr, Mapping)
        and structured_attr.get("schema") == COMMIT_OUTCOME_SCHEMA
    ):
        signed_wire = await sign_commit_outcome_wire(
            structured_attr,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
        )
        from mcp.types import CallToolResult

        return CallToolResult(
            content=result.content,
            structuredContent=signed_wire,
            isError=bool(getattr(result, "isError", False)),
        )
    if (
        isinstance(result, tuple)
        and len(result) == 2
        and isinstance(result[1], Mapping)
        and result[1].get("schema") == COMMIT_OUTCOME_SCHEMA
    ):
        signed_wire = await sign_commit_outcome_wire(
            result[1],
            tool_name=tool_name,
            idempotency_key=idempotency_key,
        )
        return (result[0], signed_wire)
    return result


def patch_mcp_tools(mcp_server) -> None:  # type: ignore[no-untyped-def]
    """
    Monkey-patches ToolManager.call_tool to extract the W3C traceparent
    from arguments (before Pydantic validation strips it) and wrap
    tool execution in a distributed OTel span.

    Call AFTER all tools are registered but BEFORE mounting the MCP app.
    """
    tool_manager = mcp_server._tool_manager
    original_call_tool = tool_manager.call_tool

    async def traced_call_tool(name, arguments, context=None, convert_result=False):  # type: ignore[no-untyped-def]
        # 1. Extract carrier BEFORE Pydantic validation strips it.
        # Create a shallow copy to avoid mutating the caller's dict.
        arguments = {**arguments} if isinstance(arguments, Mapping) else {}
        carrier = sanitize_trace_carrier(arguments.pop("_otel_carrier", None))
        otel_ctx = propagator.extract(carrier)

        # 2. Create a child span linked to the caller's trace
        with tracer.start_as_current_span(f"mcp.tool:{name}", context=otel_ctx) as span:
            # Tool arguments and results are content: only the tool name and
            # the result length go on the span.
            span.set_attribute("mcp.tool.name", name)

            # 3. Delegate to original inside a kernel attempt scope so any
            # dispatch_actuation() inside the tool folds into `attempt` on exit
            # (POAM-2026-252 / POAM-2026-253 / POAM-2026-255).
            with actuation_attempt_scope() as attempt:
                req_idem_key = extract_request_idempotency_key(
                    arguments, attempt=attempt
                )
                result = await original_call_tool(
                    name, arguments, context=context, convert_result=convert_result
                )
                req_idem_key = (
                    extract_request_idempotency_key(arguments, attempt=attempt)
                    or req_idem_key
                )

                # 4. Sanitize tool response against indirect prompt injection
                # (AI 600-1 §2.9 / A.9.2 / POAM-2026-253: never refuse after execution)
                san_outcome = await evaluate_post_execution_output(
                    name,
                    result,
                    span=span,
                    attempt=attempt,
                    transport="mcp",
                )
            if san_outcome.blocked:
                mark_request_refused()
                span.set_attribute(
                    "mcp.tool.blocked_output", san_outcome.violation or ""
                )
                span.set_attribute("mcp.tool.output_sanitized_after_execution", True)
                raise PermissionError(
                    "MCP tool response blocked by indirect prompt-injection guard "
                    f"({san_outcome.violation})"
                )
            if san_outcome.redacted and san_outcome.redacted_outcome is not None:
                result = _build_redacted_call_tool_result(san_outcome.redacted_outcome)
                result_str = san_outcome.redacted_outcome.message
            else:
                result_str = _extract_mcp_result_text(result)

            # 5. Enforce kernel ActuationAttempt agreement on normal returns (POAM-2026-255).
            # Runs after post-execution redaction so a poisoned + mismatched result is
            # both redacted (zero untrusted bytes) and status-corrected to `attempt.status`.
            enforced_outcome = enforce_post_dispatch_outcome(
                result,
                message=result_str,
                attempt=attempt,
            )
            if enforced_outcome is not None:
                result = commit_tool_result(enforced_outcome)
                result_str = enforced_outcome.message

            # 6. Bind to request and KMS-sign CommitOutcome structuredContent (POAM-2026-249).
            result = await _sign_mcp_commit_result(
                result,
                tool_name=name,
                idempotency_key=req_idem_key,
            )

            # 7. Record the result size only — never raw content (#774)
            span.set_attribute(SPAN_ATTR_MCP_TOOL_RESULT_LENGTH, len(result_str))
            return result

    # Replace the method on the instance
    tool_manager.call_tool = traced_call_tool

    tool_count = len(tool_manager.list_tools())
    logger.info(
        f"✅ Patched ToolManager.call_tool with distributed tracing "
        f"({tool_count} tools covered)"
    )


def _extract_mcp_result_text(result: Any) -> str:
    """Extract scannable text from raw or FastMCP-converted tool outputs."""
    return extract_tool_output_text(result)
