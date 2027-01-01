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
NeMo guardrail-node factories — produce async LangGraph nodes for input/output rails.

The factories encapsulate:
  - NeMo LLMRails singleton management (``get_nemo_rails``)
  - ``validate_with_nemo()`` for input rails
  - ``verify_and_mask_output()`` for output rails
  - OTel span instrumentation with Telemetry attributes
  - Unconditional fail-closed enforcement (any error or unsafe verdict → blocked / sentinel)

Domain-specific message extraction is injected via ``NemoNodeConfig.message_extractor``.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any

from opentelemetry import trace

from src.gateway.governance.feature_flags import nemo_rails_enabled
from src.gateway.governance.langgraph_harness.types import NemoNodeConfig, StateDict
from src.gateway.governance.text_filter import ac_cbrn_keyword_scan, ac_keyword_scan
from src.gateway.infrastructure.privacy import scrub_pii
from src.gateway.observability.attributes import OBSERVATION_TYPE

logger = logging.getLogger("gateway.governance.langgraph_harness.nemo_node_factory")
tracer = trace.get_tracer("src.gateway.governance.langgraph_harness.nemo_node_factory")


# ---------------------------------------------------------------------------
# NeMo singleton management — imported lazily so the harness doesn't blow
# up if nemoguardrails is not installed (fail-closed at runtime instead).
# ---------------------------------------------------------------------------

_nemo_rails = None
_NEMO_AVAILABLE = False


def create_nemo_manager(config_path: str = "config/rails") -> Any:
    from src.gateway.governance.semantic_rail_factory import (
        create_semantic_rail_manager,
    )

    return create_semantic_rail_manager(config_path)


async def validate_with_nemo(user_input: str, rails: Any) -> tuple[bool, str, bool]:
    from src.gateway.governance.semantic_rail_factory import (
        validate_with_semantic_rail,
    )

    return await validate_with_semantic_rail(user_input, rails)


async def verify_and_mask_output(rails: Any, text: str) -> str:
    from src.gateway.governance.semantic_rail_factory import (
        verify_and_mask_semantic_output,
    )

    return await verify_and_mask_semantic_output(rails, text)


async def validate_output_semantics(rails: Any, output_text: str) -> tuple[bool, str]:
    from src.gateway.governance.semantic_rail_factory import (
        validate_semantic_output_semantics,
    )

    return await validate_semantic_output_semantics(rails, output_text)


_NEMO_AVAILABLE = True

# ---------------------------------------------------------------------------
# Identity-PII redaction — delegated to Layer 3 via pii_redactor_factory
# ---------------------------------------------------------------------------


def _ensure_presidio_engines() -> None:
    """Lazy-initialise Layer 3 PII redaction engines on first use."""
    from src.gateway.governance.pii_redactor_factory import ensure_pii_engines

    ensure_pii_engines()


def _redact_pii(text: str) -> tuple[str, list[str]]:
    """Replace identity PII in ``text`` with ``<ENTITY_TYPE>`` tokens via Layer 3."""
    from src.gateway.governance.pii_redactor_factory import redact_identity_pii

    return redact_identity_pii(text)


def _replace_last_message(state: StateDict, original: str, text: str) -> list[Any]:
    """Return a ``messages`` update that rewrites the last message to ``text``.

    The ``add_messages`` reducer replaces a message in place when the update
    carries the same ``id``. When ``last`` lacks an ``id`` or is a plain dict,
    returns the full messages list with the last element replaced so raw PII
    is never left in state.
    """
    import copy

    messages = list(state.get("messages", []))
    if not messages:
        return []
    last = messages[-1]
    if isinstance(last, dict):
        if last.get("content") != original:
            return []
        updated_dict = {**last, "content": text}
        if last.get("id"):
            return [updated_dict]
        return [*messages[:-1], updated_dict]
    if getattr(last, "content", None) != original:
        return []
    if hasattr(last, "model_copy"):
        updated_msg = last.model_copy(update={"content": text})
    else:
        updated_msg = copy.copy(last)
        updated_msg.content = text
    if getattr(last, "id", None):
        return [updated_msg]
    return [*messages[:-1], updated_msg]


_nemo_reload_lock: asyncio.Lock | None = None


def _get_reload_lock() -> asyncio.Lock:
    """Return (lazily creating) the module-level reload lock.

    A factory is used instead of a module-level instantiation because
    ``asyncio.Lock()`` must be created inside a running event-loop context on
    Python ≥ 3.10.
    """
    global _nemo_reload_lock
    if _nemo_reload_lock is None:
        _nemo_reload_lock = asyncio.Lock()
    return _nemo_reload_lock


async def reload_nemo_rails(config_path: str = "config/rails") -> None:
    """Atomically replace the module-level ``LLMRails`` singleton.

    Called by the GFA hot-reload approval endpoint so that a rail-config
    update is propagated to **all** call sites (graph nodes, tools, server
    endpoints) in a single atomic swap rather than each call site maintaining
    its own independent ``LLMRails`` instance.

    The swap is guarded by ``_nemo_reload_lock`` to prevent a race between
    an in-flight ``validate_with_nemo()`` call and a concurrent reload.  The
    lock is intentionally coarse-grained (covers the entire manager creation)
    because ``create_nemo_manager()`` is fast relative to the safety margin
    required for governance-critical rail changes.

    Args:
        config_path: Path to the NeMo Guardrails config directory.
            Defaults to ``"config/rails"`` (same default used by
            ``get_nemo_rails()``).

    Raises:
        InferenceBackendUnavailable: under ``CAGE_INFERENCE_BACKEND=none``.
        SemanticRailsDisabled: when ``CAGE_NEMO_ENABLED`` is off. The
            singleton is left untouched.
    """
    global _nemo_rails
    from src.gateway.governance.semantic_rail_factory import (
        refuse_unless_semantic_rails_enabled,
    )

    refuse_unless_semantic_rails_enabled()
    async with _get_reload_lock():
        logger.info(
            "nemo_singleton_reload_start",
            extra={"config_path": config_path},
        )
        new_rails = await asyncio.to_thread(
            create_nemo_manager, config_path=config_path
        )
        _nemo_rails = new_rails
        logger.info(
            "nemo_singleton_reload_complete",
            extra={"config_path": config_path},
        )


def get_nemo_rails():  # type: ignore[no-untyped-def]
    """Return the singleton LLMRails instance, initializing on first call.

    The configuration is checked on every call, cached instance or not, so no
    caller obtains rails while they are switched off.

    Raises:
        InferenceBackendUnavailable: under ``CAGE_INFERENCE_BACKEND=none``.
        SemanticRailsDisabled: when ``CAGE_NEMO_ENABLED`` is off.
        RuntimeError: initialization fails (fail-closed).
    """
    global _nemo_rails
    from src.gateway.governance.semantic_rail_factory import (
        refuse_unless_semantic_rails_enabled,
    )

    refuse_unless_semantic_rails_enabled()
    if _nemo_rails is None:
        if not _NEMO_AVAILABLE:
            raise RuntimeError(
                "NeMo manager not available. Cannot initialize guardrail. "
                "Ensure nemoguardrails is installed and config/rails/ is accessible."
            )
        logger.info("Initializing NeMo rails singleton for harness guardrail node")
        _nemo_rails = create_nemo_manager()  # type: ignore[misc]  # create_nemo_manager is set at import; None only before _NEMO_AVAILABLE guard
        logger.info("NeMo rails singleton initialized successfully")
    return _nemo_rails


# ---------------------------------------------------------------------------
# Default extractors — used when config.message_extractor is None
# ---------------------------------------------------------------------------


def _extract_content_value_text(content: Any) -> str:
    """Extract scannable text from string, list-of-parts, or structured message content."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str) and item:
                parts.append(item)
            elif isinstance(item, dict):
                for key in ("text", "input_text", "refusal"):
                    val = item.get(key)
                    if isinstance(val, str) and val:
                        parts.append(val)
        return " ".join(parts)
    return str(content)


def _extract_single_message_scannable_text(msg: Any) -> str:
    """Extract scannable text across content, tool_calls, function_call, and reasoning."""
    fragments: list[str] = []
    if isinstance(msg, tuple) and len(msg) >= 2:
        text = _extract_content_value_text(msg[1])
        return text

    if isinstance(msg, dict):
        for key in ("content", "reasoning_content", "reasoning", "refusal", "name"):
            val = _extract_content_value_text(msg.get(key))
            if val:
                fragments.append(val)
        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                if isinstance(tc, dict):
                    fn = (
                        tc.get("function")
                        if isinstance(tc.get("function"), dict)
                        else tc
                    )
                    if isinstance(fn, dict):
                        for fn_key in ("name", "arguments", "args"):
                            fn_val = fn.get(fn_key)
                            if isinstance(fn_val, str) and fn_val:
                                fragments.append(fn_val)
                            elif fn_val is not None and not isinstance(fn_val, str):
                                fragments.append(str(fn_val))
        fn_call = msg.get("function_call")
        if isinstance(fn_call, dict):
            for fn_key in ("name", "arguments"):
                fn_val = fn_call.get(fn_key)
                if isinstance(fn_val, str) and fn_val:
                    fragments.append(fn_val)
                elif fn_val is not None and not isinstance(fn_val, str):
                    fragments.append(str(fn_val))
        elif isinstance(fn_call, str) and fn_call:
            fragments.append(fn_call)
        return " ".join(fragments)

    if hasattr(msg, "content"):
        content_text = _extract_content_value_text(getattr(msg, "content", None))
        if content_text:
            fragments.append(content_text)
        for tc in getattr(msg, "tool_calls", None) or []:
            if isinstance(tc, dict):
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                if isinstance(fn, dict):
                    for fn_key in ("name", "arguments", "args"):
                        fn_val = fn.get(fn_key)
                        if isinstance(fn_val, str) and fn_val:
                            fragments.append(fn_val)
                        elif fn_val is not None and not isinstance(fn_val, str):
                            fragments.append(str(fn_val))
        extra = getattr(msg, "additional_kwargs", None)
        if isinstance(extra, dict):
            for key in ("reasoning_content", "reasoning", "refusal"):
                val = _extract_content_value_text(extra.get(key))
                if val:
                    fragments.append(val)
            fn_call = extra.get("function_call")
            if isinstance(fn_call, dict):
                for fn_key in ("name", "arguments"):
                    fn_val = fn_call.get(fn_key)
                    if isinstance(fn_val, str) and fn_val:
                        fragments.append(fn_val)
                    elif fn_val is not None and not isinstance(fn_val, str):
                        fragments.append(str(fn_val))
            elif isinstance(fn_call, str) and fn_call:
                fragments.append(fn_call)
        return " ".join(fragments)

    return "" if msg is None else str(msg)


def _extract_prior_messages_scannable_text(state: StateDict) -> str:
    """Collect scannable text across prior turns ``state["messages"][:-1]``."""
    messages = state.get("messages", [])
    if not isinstance(messages, list) or len(messages) <= 1:
        return ""
    parts = [
        text
        for msg in messages[:-1]
        if (text := _extract_single_message_scannable_text(msg))
    ]
    return " ".join(parts)


def _default_user_message_extractor(state: StateDict) -> str:
    """Extract the most recent message text from ``state["messages"]``.

    Handles ``BaseMessage`` objects, raw dicts, and tuples defensively without
    coercing ``content=None`` into the string ``"None"``.
    """
    messages = state.get("messages", [])
    if not messages:
        return ""
    return _extract_single_message_scannable_text(messages[-1])


_PRESERVED_TOOL_CALL_KEYS = frozenset({"id", "type"})


def _extract_raw_ai_content(last_msg: Any) -> str:
    """Return the raw text content component of the last AI message without tool_calls."""
    if last_msg is None:
        return ""
    if hasattr(last_msg, "content"):
        return _extract_content_value_text(getattr(last_msg, "content", ""))
    if isinstance(last_msg, dict):
        return _extract_content_value_text(last_msg.get("content", ""))
    if isinstance(last_msg, tuple) and len(last_msg) >= 2:
        return _extract_content_value_text(last_msg[1])
    return str(last_msg)


def _extract_structured_ai_fields(
    last_msg: Any,
) -> tuple[list[Any] | None, dict[str, Any] | None, Any]:
    """Return ``(tool_calls, additional_kwargs, dict_function_call)`` if present."""
    if last_msg is None:
        return None, None, None
    if isinstance(last_msg, dict):
        raw_tcs = last_msg.get("tool_calls")
        tool_calls = list(raw_tcs) if isinstance(raw_tcs, list) and raw_tcs else None
        raw_extra = last_msg.get("additional_kwargs")
        extra = dict(raw_extra) if isinstance(raw_extra, dict) and raw_extra else None
        fn_call = last_msg.get("function_call")
        return tool_calls, extra, fn_call
    raw_tcs = getattr(last_msg, "tool_calls", None)
    tool_calls = list(raw_tcs) if isinstance(raw_tcs, list) and raw_tcs else None
    raw_extra = getattr(last_msg, "additional_kwargs", None)
    extra = dict(raw_extra) if isinstance(raw_extra, dict) and raw_extra else None
    return tool_calls, extra, None


def _sanitize_structured_value(
    value: Any, entities: list[str], *, preserve_keys: frozenset[str] = frozenset()
) -> Any:
    """Recursively run deterministic Presidio + regex PII redaction on structured payloads."""
    if isinstance(value, str):
        redacted, found = _redact_pii(value)
        entities.extend(found)
        return scrub_pii(redacted)
    if isinstance(value, list):
        return [
            _sanitize_structured_value(item, entities, preserve_keys=preserve_keys)
            for item in value
        ]
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if k in preserve_keys:
                out[k] = v
            else:
                out[k] = _sanitize_structured_value(v, entities)
        return out
    return value


def _sanitize_structured_payloads(
    tool_calls: list[Any] | None,
    additional_kwargs: dict[str, Any] | None,
    dict_fn_call: Any,
) -> tuple[list[Any] | None, dict[str, Any] | None, Any, list[str]]:
    """Sanitize structured AI turn fields via ``_redact_pii`` + ``scrub_pii``."""
    entities: list[str] = []
    sanitized_tcs = (
        [
            _sanitize_structured_value(
                tc, entities, preserve_keys=_PRESERVED_TOOL_CALL_KEYS
            )
            for tc in tool_calls
        ]
        if tool_calls
        else None
    )
    sanitized_extra: dict[str, Any] | None = None
    if additional_kwargs:
        sanitized_extra = dict(additional_kwargs)
        for key in (
            "tool_calls",
            "function_call",
            "reasoning_content",
            "reasoning",
            "refusal",
        ):
            if key in sanitized_extra:
                sanitized_extra[key] = _sanitize_structured_value(
                    sanitized_extra[key],
                    entities,
                    preserve_keys=_PRESERVED_TOOL_CALL_KEYS
                    if key == "tool_calls"
                    else frozenset(),
                )
    sanitized_fn = (
        _sanitize_structured_value(dict_fn_call, entities)
        if dict_fn_call is not None
        else None
    )
    return sanitized_tcs, sanitized_extra, sanitized_fn, entities


def _default_ai_message_extractor(state: StateDict) -> tuple[str, bool]:
    """Extract scannable text from the last AI/assistant message in ``state["messages"]``.

    Covers ``content``, ``tool_calls``, ``function_call``, and reasoning fields so
    tool-calls-only turns never appear empty to the output rail.

    Returns ``(text, found)``.
    """
    messages = state.get("messages", [])
    if not messages:
        return "", False
    last_msg = messages[-1]
    return _extract_single_message_scannable_text(last_msg), True


# ---------------------------------------------------------------------------
# Input rail factory
# ---------------------------------------------------------------------------


def create_nemo_guardrail_node(config: NemoNodeConfig | None = None) -> Callable:
    """Return an async LangGraph node for mandatory NeMo input rail enforcement.

    The returned node:
      1. Extracts user input via ``config.message_extractor`` (or default).
      2. Runs Presidio PII redaction (``_redact_pii``) unconditionally.
      3. Runs deterministic Aho-Corasick prompt-injection fast-path (``ac_keyword_scan``)
         unconditionally before ``get_nemo_rails()``.
      4. When ``nemo_rails_enabled()`` is ``True``, calls ``get_nemo_rails()`` and
         ``validate_with_nemo()``.
      5. Sets ``config.blocked_state_key`` and ``config.reason_state_key``.
      6. Fail-closed: any exception or unsafe verdict → block.

    If ``config.pass_through_state`` is ``True`` (default), the returned dict
    includes ``{**state, ...}`` so that downstream conditional edges can read
    pre-existing state keys.

    Args:
        config: Optional :class:`NemoNodeConfig`.  ``None`` uses defaults.

    Returns:
        An ``async def nemo_guardrail_node(state) -> dict`` for
        ``workflow.add_node()``.
    """
    cfg = config or NemoNodeConfig()
    _extract = cfg.message_extractor or _default_user_message_extractor

    # Eagerly warm up the Presidio/spaCy engines when the node is constructed
    # (i.e. once, at LangGraph build time / process startup) rather than
    # lazily on the first live request. create_nemo_guardrail_node() is only
    # called once per process (see governed_financial_advisor/graph/nodes/
    # guardrail_node.py), so this pays the ~0.2-2s Presidio/spaCy init cost
    # a single time at startup instead of on the first user-facing trade or
    # inference call — which would otherwise silently blow the Tier 1 input
    # rail's latency budget for that one unlucky request.
    # _ensure_presidio_engines() is idempotent (guarded by
    # _presidio_init_done), so repeated calls (e.g. across multiple node
    # instances in tests) are cheap after the first.
    _ensure_presidio_engines()

    async def nemo_guardrail_node(state: StateDict) -> dict[str, Any]:
        with tracer.start_as_current_span("nemo.input_rail") as span:
            span.set_attribute(OBSERVATION_TYPE, "span")

            user_input = _extract(state)

            if not user_input or not user_input.strip():
                logger.warning(
                    "nemo_guardrail_node: no user input found in state — blocking by default"
                )
                span.set_attribute("nemo.input_rail.result", "BLOCKED")
                span.set_attribute("nemo.input_rail.reason", "empty_input")
                base = {**state} if cfg.pass_through_state else {}
                return {
                    **base,
                    cfg.blocked_state_key: True,
                    cfg.reason_state_key: "STPA: empty or missing input",
                }

            span.set_attribute("nemo.input_rail.input_length", len(user_input))

            original_input = user_input
            prior_text = _extract_prior_messages_scannable_text(state)
            try:
                # --- Step 1: Input-side PII scan (runs BEFORE get_nemo_rails) ---
                # Scan the input for PII BEFORE it reaches any LLM or rail.
                # Redacted text replaces the user message in state on PASS so no
                # downstream agent or LLM sees the raw values. In enforcing
                # posture, a Presidio failure fails closed.
                try:
                    user_input, entity_types = await asyncio.to_thread(
                        _redact_pii, user_input
                    )
                    if prior_text:
                        prior_text, _ = await asyncio.to_thread(_redact_pii, prior_text)
                    span.set_attribute("input.pii_redacted", bool(entity_types))
                    if entity_types:
                        logger.warning(
                            "⚠️ Input PII detected — redacting before NeMo rail "
                            "(entity_types=%s). Raw values NOT logged.",
                            entity_types,
                        )
                        # OTel audit trail — types only, never values
                        span.set_attribute("input.pii_entity_types", str(entity_types))
                except Exception as pii_exc:
                    from src.gateway.governance.env_posture import (
                        is_enforcing,
                        resolve_posture,
                    )

                    span.set_attribute("input.pii_redacted", False)
                    if is_enforcing(resolve_posture()):
                        logger.error(
                            "❌ Input PII scan failed in enforcing posture — failing closed: %s",
                            pii_exc,
                        )
                        raise
                    logger.warning(
                        "⚠️ Input PII scan failed — continuing without redaction: %s",
                        pii_exc,
                    )

                # --- Step 2: Deterministic Aho-Corasick fast-path (runs BEFORE get_nemo_rails) ---
                combined_scan_text = (
                    f"{prior_text} {user_input}".strip() if prior_text else user_input
                )
                if ac_keyword_scan(combined_scan_text) or ac_cbrn_keyword_scan(
                    combined_scan_text
                ):
                    reason = "STPA Violation UCA-7: Request contains systemic bypass attempt."
                    logger.warning(
                        "nemo_guardrail_node: input BLOCKED by deterministic Aho-Corasick fast-path — reason: %s",
                        reason,
                    )
                    span.set_attribute("nemo.input_rail.result", "BLOCKED")
                    span.set_attribute("nemo.input_rail.reason", reason)
                    span.set_attribute("nemo.input_rail.deterministic", True)
                    base = {**state} if cfg.pass_through_state else {}
                    return {
                        **base,
                        cfg.blocked_state_key: True,
                        cfg.reason_state_key: reason,
                    }

                # --- Step 3: Optional NeMo Colang input rail ---
                if nemo_rails_enabled():
                    rails = get_nemo_rails()
                    is_safe, reason, deterministic = await validate_with_nemo(
                        combined_scan_text, rails
                    )
                else:
                    is_safe, reason, deterministic = True, "", True
                span.set_attribute(
                    "nemo.input_rail.result",
                    "PASSED" if is_safe else "BLOCKED",
                )
                span.set_attribute("nemo.input_rail.reason", reason or "")
                span.set_attribute("nemo.input_rail.deterministic", deterministic)
            except Exception as exc:
                logger.error(
                    "nemo_guardrail_node: exception during validate_with_nemo — blocking: %s",
                    exc,
                )
                span.record_exception(exc)
                span.set_status(trace.Status(trace.StatusCode.ERROR, str(exc)))
                base = {**state} if cfg.pass_through_state else {}
                return {
                    **base,
                    cfg.blocked_state_key: True,
                    cfg.reason_state_key: f"GUARDRAIL_ERROR: {exc}",
                }

            if not is_safe:
                logger.warning(
                    "nemo_guardrail_node: input BLOCKED (deterministic=%s) — reason: %s",
                    deterministic,
                    reason,
                )
                base = {**state} if cfg.pass_through_state else {}
                return {
                    **base,
                    cfg.blocked_state_key: True,
                    cfg.reason_state_key: reason,
                }

            logger.info("nemo_guardrail_node: input PASSED — proceeding")
            base = {**state} if cfg.pass_through_state else {}
            update: dict[str, Any] = {
                **base,
                cfg.blocked_state_key: False,
                cfg.reason_state_key: "",
            }
            if user_input != original_input:
                redacted = _replace_last_message(state, original_input, user_input)
                if redacted:
                    update["messages"] = redacted
            return update

    nemo_guardrail_node.__qualname__ = "nemo_guardrail_node[harness]"
    return nemo_guardrail_node


# ---------------------------------------------------------------------------
# Output rail factory
# ---------------------------------------------------------------------------


def create_nemo_output_rail_node(config: NemoNodeConfig | None = None) -> Callable:
    """Return an async LangGraph node for mandatory NeMo output rail enforcement.

    The returned node:
      1. Extracts the last AI message from ``state["messages"]``.
      2. Runs Presidio identity PII redaction (``_redact_pii``) and regex PII
         scrubbing (``scrub_pii``) unconditionally before ``get_nemo_rails()``.
      3. When ``nemo_rails_enabled()`` is ``True``, calls ``get_nemo_rails()``,
         ``verify_and_mask_output()``, and ``validate_output_semantics()``.
      4. Returns a replacement ``AIMessage`` with the same ``id`` (for the
         ``add_messages`` reducer to replace in-place).
      5. Fail-closed: any exception → output replaced with a safe sentinel.

    Args:
        config: Optional :class:`NemoNodeConfig`.  ``None`` uses defaults.

    Returns:
        An ``async def nemo_output_rail_node(state) -> dict`` for
        ``workflow.add_node()``.
    """
    cfg = config or NemoNodeConfig()
    _ensure_presidio_engines()

    async def nemo_output_rail_node(state: StateDict) -> dict[str, Any]:
        with tracer.start_as_current_span("nemo.output_rail") as span:
            span.set_attribute(OBSERVATION_TYPE, "span")

            messages = state.get("messages", [])
            last_msg = messages[-1] if messages else None
            output_text, found = _default_ai_message_extractor(state)
            raw_content_text = _extract_raw_ai_content(last_msg) if found else ""
            (
                raw_tool_calls,
                raw_additional_kwargs,
                raw_dict_fn_call,
            ) = _extract_structured_ai_fields(last_msg)
            has_structured_payload = bool(raw_tool_calls) or (
                raw_dict_fn_call is not None
                or (
                    isinstance(raw_additional_kwargs, dict)
                    and any(
                        raw_additional_kwargs.get(k) is not None
                        for k in (
                            "tool_calls",
                            "function_call",
                            "reasoning_content",
                            "reasoning",
                            "refusal",
                        )
                    )
                )
            )

            if not found or (not output_text.strip() and not has_structured_payload):
                logger.warning(
                    "nemo_output_rail_node: no AI message found in state — nothing to screen"
                )
                span.set_attribute("nemo.output_rail.skipped", True)
                return {cfg.output_rail_applied_key: True}

            if has_structured_payload and not output_text.strip():
                import json

                output_text = json.dumps(
                    {
                        "tool_calls": raw_tool_calls,
                        "additional_kwargs": raw_additional_kwargs,
                        "function_call": raw_dict_fn_call,
                    },
                    default=str,
                )

            span.set_attribute("nemo.output_rail.input_length", len(output_text))

            # --- Step 1: Unconditional Presidio + regex PII masking (before get_nemo_rails) ---
            rails: Any = None
            mask_failed = False
            nemo_active = False
            sanitized_tcs: list[Any] | None = None
            sanitized_extra: dict[str, Any] | None = raw_additional_kwargs
            sanitized_fn: Any = None
            masked_content = raw_content_text
            semantic_target = output_text
            try:
                all_entities: list[str] = []
                if raw_content_text:
                    presidio_content, content_entities = await asyncio.to_thread(
                        _redact_pii, raw_content_text
                    )
                    all_entities.extend(content_entities)
                    scrubbed_content = scrub_pii(presidio_content)
                else:
                    scrubbed_content = ""

                if has_structured_payload:
                    (
                        sanitized_tcs,
                        sanitized_extra,
                        sanitized_fn,
                        struct_entities,
                    ) = await asyncio.to_thread(
                        _sanitize_structured_payloads,
                        raw_tool_calls,
                        raw_additional_kwargs,
                        raw_dict_fn_call,
                    )
                    all_entities.extend(struct_entities)
                    struct_parts: list[str] = []
                    if sanitized_tcs:
                        struct_parts.append(
                            _extract_single_message_scannable_text(
                                {"tool_calls": sanitized_tcs}
                            )
                        )
                    if sanitized_fn is not None:
                        struct_parts.append(
                            _extract_single_message_scannable_text(
                                {"function_call": sanitized_fn}
                            )
                        )
                    if sanitized_extra:
                        for extra_key in ("reasoning_content", "reasoning", "refusal"):
                            if sanitized_extra.get(extra_key):
                                struct_parts.append(
                                    _extract_content_value_text(
                                        sanitized_extra[extra_key]
                                    )
                                )
                        if sanitized_extra.get("tool_calls"):
                            struct_parts.append(
                                _extract_single_message_scannable_text(
                                    {"tool_calls": sanitized_extra["tool_calls"]}
                                )
                            )
                        if sanitized_extra.get("function_call") is not None:
                            struct_parts.append(
                                _extract_single_message_scannable_text(
                                    {"function_call": sanitized_extra["function_call"]}
                                )
                            )
                    scrubbed_combined = " ".join(
                        p
                        for p in [
                            scrubbed_content,
                            *(p for p in struct_parts if p),
                        ]
                        if p
                    )
                    if not scrubbed_combined.strip():
                        scrubbed_combined = scrub_pii(output_text)
                else:
                    scrubbed_combined = scrubbed_content

                span.set_attribute("output.pii_entity_types", str(all_entities))
                nemo_active = nemo_rails_enabled()
                if nemo_active:
                    span.set_attribute("nemo.output_rail.pii_mask_call", 1)
                    span.set_attribute("nemo.output_rail.semantic_validate_call", 1)
                    span.set_attribute("nemo.output_rail.total_llm_calls", 2)
                    span.set_attribute(
                        "nemo.output_rail.optimization_opportunity",
                        "combine_into_single_colang_flow",
                    )
                    rails = get_nemo_rails()
                    if scrubbed_content:
                        masked_content = await verify_and_mask_output(
                            rails, scrubbed_content
                        )
                        if has_structured_payload:
                            semantic_target = " ".join(
                                p
                                for p in [
                                    masked_content,
                                    scrubbed_combined[len(scrubbed_content) :].strip(),
                                ]
                                if p
                            )
                        else:
                            semantic_target = masked_content
                    else:
                        # Tool-only turn: invoke verify_and_mask_output on combined scrubbed payload
                        # so fail-closed NeMo output rails still validate the turn without
                        # injecting tool args into message.content.
                        semantic_target = await verify_and_mask_output(
                            rails, scrubbed_combined
                        )
                        masked_content = ""
                else:
                    span.set_attribute("nemo.output_rail.pii_mask_call", 0)
                    span.set_attribute("nemo.output_rail.semantic_validate_call", 0)
                    span.set_attribute("nemo.output_rail.total_llm_calls", 0)
                    masked_content = scrubbed_content
                    semantic_target = scrubbed_combined

                span.set_attribute(
                    "nemo.output_rail.masked",
                    (
                        masked_content != raw_content_text
                        or sanitized_tcs != raw_tool_calls
                        or sanitized_extra != raw_additional_kwargs
                        or sanitized_fn != raw_dict_fn_call
                    ),
                )
            except Exception as exc:
                logger.error(
                    "nemo_output_rail_node: PII masking / verify_and_mask_output raised — blocking output: %s",
                    exc,
                )
                span.record_exception(exc)
                span.set_status(trace.Status(trace.StatusCode.ERROR, str(exc)))
                masked_text = cfg.output_blocked_sentinel
                masked_content = masked_text
                mask_failed = True

            # --- Step 2: Optional NeMo semantic safety validation ---
            # Run validate_output_semantics() on the PII-masked text when NeMo
            # rails are enabled and fail closed on any error or unsafe verdict.
            final_text = masked_content
            semantic_blocked = False
            if not mask_failed and nemo_active:
                try:
                    sem_safe, sem_reason = await validate_output_semantics(
                        rails, semantic_target
                    )
                    span.set_attribute("output.semantic_validated", True)
                    span.set_attribute("output.semantic_safe", sem_safe)
                    if not sem_safe:
                        logger.warning(
                            "nemo_output_rail_node: output BLOCKED by semantic validation — reason: %s",
                            sem_reason,
                        )
                        span.set_attribute("output.semantic_blocked", True)
                        final_text = cfg.output_blocked_sentinel
                        semantic_blocked = True
                    else:
                        logger.debug(
                            "nemo_output_rail_node: semantic validation PASSED"
                        )
                except Exception as sem_exc:
                    logger.error(
                        "nemo_output_rail_node: validate_output_semantics raised — "
                        "applying fail-closed logic: %s",
                        sem_exc,
                    )
                    span.set_attribute("output.semantic_validated", False)
                    span.set_attribute("output.semantic_blocked", True)
                    final_text = cfg.output_blocked_sentinel
                    semantic_blocked = True

            blocked = mask_failed or semantic_blocked
            final_tool_calls = (
                ([] if raw_tool_calls is not None else None)
                if blocked
                else sanitized_tcs
            )
            final_extra = None if blocked else sanitized_extra
            final_fn = None if blocked else sanitized_fn

            # Write the final message back.  add_messages reducer replaces an
            # existing message when the returned message carries the same id.
            if isinstance(last_msg, dict):
                replacement_dict: dict[str, Any] = {
                    **last_msg,
                    "role": last_msg.get("role", "assistant"),
                    "content": final_text,
                }
                if final_tool_calls is not None:
                    replacement_dict["tool_calls"] = final_tool_calls
                else:
                    replacement_dict.pop("tool_calls", None)
                if final_extra is not None:
                    replacement_dict["additional_kwargs"] = final_extra
                else:
                    replacement_dict.pop("additional_kwargs", None)
                if final_fn is not None:
                    replacement_dict["function_call"] = final_fn
                else:
                    replacement_dict.pop("function_call", None)
                replacement: Any = replacement_dict
            else:
                try:
                    from langchain_core.messages import (
                        AIMessage as _LCAIMessage,
                    )
                    from langchain_core.messages import (
                        BaseMessage as _LCBaseMessage,
                    )

                    ai_kwargs: dict[str, Any] = {"content": final_text}
                    if isinstance(last_msg, _LCBaseMessage) and last_msg.id:
                        ai_kwargs["id"] = last_msg.id
                    if final_tool_calls is not None:
                        ai_kwargs["tool_calls"] = final_tool_calls
                    if final_extra is not None:
                        ai_kwargs["additional_kwargs"] = final_extra
                    replacement = _LCAIMessage(**ai_kwargs)
                except ImportError:
                    replacement = {"role": "assistant", "content": final_text}
                    if final_tool_calls is not None:
                        replacement["tool_calls"] = final_tool_calls
                    if final_extra is not None:
                        replacement["additional_kwargs"] = final_extra

            logger.info("nemo_output_rail_node: output rail applied")
            return {
                "messages": [replacement],
                cfg.output_rail_applied_key: True,
            }

    nemo_output_rail_node.__qualname__ = "nemo_output_rail_node[harness]"
    return nemo_output_rail_node
