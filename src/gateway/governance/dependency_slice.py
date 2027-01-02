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

"""Structural dependency-slice recording and scoped drift comparison.

During a governance evaluation (`validate_action`, `run_pipeline`, `_defer_commit`),
active readers of thresholds, regulatory control mappings, and assembly-bound
tier configuration emit each actually consulted value into a request-local
``ContextVar`` via :func:`record_dependency`. Downstream stages never maintain
hand-curated manifests: helpers that reach into ``THRESHOLDS``,
``ControlRegistry``, ``ConsensusGate``, ``TradeConfidenceTier``,
``BoundingContractRegistry``, ``FiscalLimitGuard``, ``WarrantCache``, or
``WarrantStage`` record the exact values handed out.

At ``revalidate_post_hitl()`` time, only the recorded slice is compared against
the running governor's effective evaluation state (what an incoming request right
now would actually be evaluated under), preventing both silent under-recording
and false-negative or phantom-drift queue invalidation.
"""

from __future__ import annotations

import copy
import math
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from enum import Enum
from typing import Any, Final, Protocol, runtime_checkable

THRESHOLDS_PREFIX: Final[str] = "thresholds:"
CONTROL_PREFIX: Final[str] = "control:"
ASSEMBLED_PREFIX: Final[str] = "assembled:"
MALFORMED_SLICE_KEY: Final[str] = "__malformed_dependency_slice__"


class _MissingDependencyType:
    """Sentinel representing an absent dependency on the active governor."""

    def __repr__(self) -> str:
        return "MISSING_DEPENDENCY"


class _AbsentDependencyType:
    """Sentinel representing a mapping key absent at leaf level."""

    def __repr__(self) -> str:
        return "ABSENT_DEPENDENCY"


MISSING_DEPENDENCY: Final[_MissingDependencyType] = _MissingDependencyType()
ABSENT_DEPENDENCY: Final[_AbsentDependencyType] = _AbsentDependencyType()

_ACTIVE_SLICE: ContextVar[dict[str, Any] | None] = ContextVar(
    "cage_active_dependency_slice", default=None
)


def is_capturing_dependencies() -> bool:
    """Return True when a structural dependency recorder is active on this task."""
    return _ACTIVE_SLICE.get() is not None


@contextmanager
def capture_dependencies() -> Iterator[dict[str, Any]]:
    """Collect every dependency read performed on the current async context.

    Nested scopes merge their recorded dependencies back into the enclosing
    scope on exit so helper calls remain composable without losing reads.
    """
    parent = _ACTIVE_SLICE.get()
    captured: dict[str, Any] = {}
    token = _ACTIVE_SLICE.set(captured)
    try:
        yield captured
    finally:
        _ACTIVE_SLICE.reset(token)
        if parent is not None and captured:
            parent.update(captured)


@contextmanager
def suspend_dependency_capture() -> Iterator[None]:
    """Temporarily suspend dependency capture (e.g. while resolving drift targets)."""
    token = _ACTIVE_SLICE.set(None)
    try:
        yield
    finally:
        _ACTIVE_SLICE.reset(token)


def _is_absent_marker(value: Any) -> bool:
    return (
        isinstance(value, Mapping)
        and len(value) == 1
        and value.get("__absent__") is True
    )


def freeze_dependency_value(value: Any) -> Any:
    """Convert ``value`` into a deterministic JSON-safe canonical primitive."""
    if value is MISSING_DEPENDENCY:
        return MISSING_DEPENDENCY
    if value is ABSENT_DEPENDENCY or _is_absent_marker(value):
        return {"__absent__": True}
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        return {"__non_finite__": repr(value)}
    if isinstance(value, Enum):
        return freeze_dependency_value(value.value)
    if isinstance(value, Mapping):
        return {
            str(k): freeze_dependency_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (set, frozenset)):
        items = [freeze_dependency_value(v) for v in value]
        return sorted(items, key=repr)
    if isinstance(value, Sequence):
        return [freeze_dependency_value(v) for v in value]
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        try:
            return freeze_dependency_value(model_dump(mode="json"))
        except TypeError:
            return freeze_dependency_value(model_dump())
    return str(value)


def freeze_dependency_slice(slice_data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a canonical sorted dictionary copy of ``slice_data``."""
    return {
        str(k): freeze_dependency_value(v)
        for k, v in sorted(slice_data.items(), key=lambda kv: str(kv[0]))
    }


def record_dependency(key: str, value: Any) -> None:
    """Record ``(key, value)`` into the active dependency slice, if capturing."""
    active = _ACTIVE_SLICE.get()
    if active is None:
        return
    active[str(key)] = freeze_dependency_value(value)


def record_dependencies(mapping: Mapping[str, Any]) -> None:
    """Record all key/value pairs from ``mapping`` when capturing."""
    active = _ACTIVE_SLICE.get()
    if active is None:
        return
    for key, value in mapping.items():
        active[str(key)] = freeze_dependency_value(value)


def _is_non_finite_marker(value: Any) -> bool:
    return isinstance(value, dict) and "__non_finite__" in value and len(value) == 1


def _is_real_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def dependency_values_equal(recorded: Any, current: Any) -> bool:
    """Strictly compare two canonical dependency values without bool/int coercion."""
    if recorded is MISSING_DEPENDENCY or current is MISSING_DEPENDENCY:
        return False
    a = freeze_dependency_value(recorded)
    b = freeze_dependency_value(current)
    if _is_non_finite_marker(a) or _is_non_finite_marker(b):
        return False
    a_absent = _is_absent_marker(a)
    b_absent = _is_absent_marker(b)
    if a_absent or b_absent:
        return a_absent and b_absent
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if _is_real_number(a) and _is_real_number(b):
        return float(a) == float(b)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(
            dependency_values_equal(x, y) for x, y in zip(a, b, strict=True)
        )
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a.keys()) == set(b.keys()) and all(
            dependency_values_equal(a[k], b[k]) for k in a
        )
    return type(a) is type(b) and bool(a == b)


def diff_dependency_slice(
    recorded_slice: Mapping[str, Any],
    resolver: Callable[[str], Any],
) -> dict[str, tuple[Any, Any]]:
    """Return ``{key: (recorded, current)}`` for keys whose effective state drifted."""
    drifted: dict[str, tuple[Any, Any]] = {}
    with suspend_dependency_capture():
        for key, recorded_val in recorded_slice.items():
            try:
                current_val = resolver(key)
            except Exception:
                current_val = MISSING_DEPENDENCY
            if not dependency_values_equal(recorded_val, current_val):
                drifted[str(key)] = (recorded_val, current_val)
    return drifted


class RecordedDictProxy(dict[str, Any]):
    """Dictionary wrapper that records key lookups when dependency capture is active."""

    def __init__(self, data: Mapping[str, Any], *, prefix: str) -> None:
        super().__init__(data)
        self._dep_prefix = prefix

    def _wrap_or_record(self, key: Any, value: Any) -> Any:
        key_str = str(key)
        full_key = f"{self._dep_prefix}.{key_str}"
        if isinstance(value, Mapping) and not isinstance(value, RecordedDictProxy):
            return RecordedDictProxy(value, prefix=full_key)
        record_dependency(full_key, value)
        return value

    def __getitem__(self, key: str) -> Any:
        val = super().__getitem__(key)
        return self._wrap_or_record(key, val)

    def get(self, key: str, default: Any = None) -> Any:
        if key in self:
            val = super().__getitem__(key)
            return self._wrap_or_record(key, val)
        full_key = f"{self._dep_prefix}.{key}"
        record_dependency(full_key, ABSENT_DEPENDENCY)
        return copy.deepcopy(default) if isinstance(default, Mapping) else default

    def __copy__(self) -> dict[str, Any]:
        return dict(self)

    def __deepcopy__(self, memo: dict[int, Any]) -> dict[str, Any]:
        return copy.deepcopy(dict(self), memo)


def wrap_threshold_member(full_key: str, val: Any) -> Any:
    """Wrap nested threshold models/dicts or record leaf reads when capturing."""
    if hasattr(type(val), "model_fields"):
        return RecordedModelProxy(val, prefix=full_key)
    if isinstance(val, Mapping):
        return RecordedDictProxy(val, prefix=full_key)
    record_dependency(full_key, val)
    return val


class RecordedModelProxy:
    """Transparent attribute wrapper recording field reads on a Pydantic model."""

    def __init__(self, target: Any, *, prefix: str) -> None:
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_dep_prefix", prefix)

    def __getattr__(self, name: str) -> Any:
        target = object.__getattribute__(self, "_target")
        prefix = object.__getattribute__(self, "_dep_prefix")
        val = getattr(target, name)
        if name.startswith("_") or callable(val):
            return val
        return wrap_threshold_member(f"{prefix}.{name}", val)

    def __repr__(self) -> str:
        target = object.__getattribute__(self, "_target")
        return repr(target)

    def __eq__(self, other: object) -> bool:
        target = object.__getattribute__(self, "_target")
        return bool(target == other)


__all__ = [
    "ABSENT_DEPENDENCY",
    "ASSEMBLED_PREFIX",
    "CONTROL_PREFIX",
    "MALFORMED_SLICE_KEY",
    "MISSING_DEPENDENCY",
    "THRESHOLDS_PREFIX",
    "RecordedDictProxy",
    "RecordedModelProxy",
    "capture_dependencies",
    "classify_with_dependencies",
    "dependency_values_equal",
    "diff_dependency_slice",
    "enforce_post_hitl_dependency_drift",
    "extract_token_dependency_slice",
    "freeze_dependency_slice",
    "freeze_dependency_value",
    "is_capturing_dependencies",
    "record_dependencies",
    "record_dependency",
    "resolve_assembled_from",
    "resolve_barrier_dependency",
    "resolve_dot_dependency",
    "resolve_governor_dependency",
    "suspend_dependency_capture",
    "verdict_handler_kwargs",
    "wrap_threshold_member",
]


def resolve_dot_dependency(root: Any, dot_path: str) -> Any:
    """Resolve ``dot_path`` across Pydantic models and Mappings without collapsing states.

    Returns ``None`` for explicit ``None``, ``ABSENT_DEPENDENCY`` when an
    existing parent ``Mapping`` lacks the leaf key, and ``MISSING_DEPENDENCY``
    when any intermediate parent or model field is absent or untraversable.
    """
    if not dot_path or not isinstance(dot_path, str):
        return MISSING_DEPENDENCY
    parts = dot_path.split(".")
    if any(not part for part in parts):
        return MISSING_DEPENDENCY
    current: Any = root
    for part in parts[:-1]:
        if hasattr(type(current), "model_fields"):
            if part not in type(current).model_fields:
                return MISSING_DEPENDENCY
            current = getattr(current, part)
        elif isinstance(current, Mapping):
            if part not in current:
                return MISSING_DEPENDENCY
            current = current[part]
        else:
            return MISSING_DEPENDENCY
    leaf = parts[-1]
    if hasattr(type(current), "model_fields"):
        if leaf not in type(current).model_fields:
            return MISSING_DEPENDENCY
        return getattr(current, leaf)
    if isinstance(current, Mapping):
        if leaf not in current:
            return ABSENT_DEPENDENCY
        return current[leaf]
    return MISSING_DEPENDENCY


@runtime_checkable
class _AssembledDependencyResolver(Protocol):
    def resolve_assembled_dependency(self, subkey: str) -> Any: ...


def resolve_assembled_from(target: Any, subkey: str) -> Any:
    """Delegate an assembled dependency lookup to ``target`` if it exposes one."""
    if isinstance(target, _AssembledDependencyResolver) and callable(
        getattr(target, "resolve_assembled_dependency", None)
    ):
        return target.resolve_assembled_dependency(subkey)
    return MISSING_DEPENDENCY


def resolve_barrier_dependency(engine_or_engines: Any, subkey: str) -> Any:
    """Resolve an assembled ``barrier.<invariant_id>.<field>`` dependency key."""
    if not subkey.startswith("barrier.") or "." not in subkey[len("barrier.") :]:
        return MISSING_DEPENDENCY
    inv_id, field = subkey[len("barrier.") :].rsplit(".", 1)
    candidates = (
        engine_or_engines
        if isinstance(engine_or_engines, (tuple, list))
        else (engine_or_engines,)
    )
    for barrier in candidates:
        if barrier is None:
            continue
        invariant = getattr(barrier, "_invariant", None) or getattr(
            barrier, "invariant", None
        )
        if invariant is None or getattr(invariant, "invariant_id", None) != inv_id:
            continue
        if field == "gamma":
            ov = getattr(barrier, "_gamma_override", None)
            return float(ov if ov is not None else invariant.gamma)
        if field == "threshold":
            resolve_fn = getattr(barrier, "_resolve_threshold", None)
            if callable(resolve_fn):
                return float(resolve_fn())
    return MISSING_DEPENDENCY


def extract_snapshot_dependency_slice(snapshot: Any) -> dict[str, Any]:
    """Read and validate ``dependency_slice`` from an ``opa_input_snapshot`` mapping."""
    if not isinstance(snapshot, Mapping) or "dependency_slice" not in snapshot:
        return {}
    raw = snapshot.get("dependency_slice")
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        return {MALFORMED_SLICE_KEY: True}
    return {str(k): v for k, v in raw.items()}


def extract_token_dependency_slice(token: Any) -> dict[str, Any]:
    """Extract a dependency slice from a ``DeferToken`` or duck-typed token stub."""
    direct = getattr(token, "dependency_slice", None)
    if isinstance(direct, Mapping):
        return {str(k): v for k, v in direct.items()}
    return extract_snapshot_dependency_slice(getattr(token, "opa_input_snapshot", None))


def classify_with_dependencies(
    classifier: Any, context: Any, action: str
) -> tuple[Any, dict[str, Any]]:
    """Run ``classifier.classify(context, action)`` under dependency capture."""
    with capture_dependencies() as captured:
        result = classifier.classify(context, action)
    return result, captured


def verdict_handler_kwargs(
    handler: Any,
    result: Any,
    classify_deps: Mapping[str, Any],
    *,
    require_handlers: tuple[Any, ...],
    deny_handler: Any,
    evaluated_param_specs: Any,
    stage_coverage_kwargs: Mapping[str, Any],
    emit_side_effects: bool,
) -> dict[str, Any]:
    """Assemble verdict handler kwargs including structural dependency slice."""
    kwargs: dict[str, Any] = {"reliance": result.reliance}
    if handler in require_handlers:
        kwargs["dependency_slice"] = {**result.dependency_slice, **classify_deps}
    if handler is deny_handler:
        kwargs["evaluated_param_specs"] = evaluated_param_specs
        kwargs.update(stage_coverage_kwargs)
    if not emit_side_effects:
        kwargs["emit_side_effects"] = False
    return kwargs


def _resolve_governor_assembled_dependency(governor: Any, subkey: str) -> Any:
    components = governor.components
    for obj in (
        components.consensus,
        components.safety_filter,
        *governor.tiers,
    ):
        val = resolve_assembled_from(obj, subkey)
        if val is not MISSING_DEPENDENCY:
            return val

    barrier_val = resolve_barrier_dependency(components.safety_filter, subkey)
    if barrier_val is not MISSING_DEPENDENCY:
        return barrier_val

    if subkey in {
        "warrant.max_age_seconds",
        "warrant.fetch_timeout_seconds",
        "warrant.jurisdiction",
    } or subkey.startswith("norm_binding."):
        warrant_stage = next(
            (s for s in governor.stages if getattr(s, "name", None) == "warrant"),
            None,
        )
        if warrant_stage is None:
            return MISSING_DEPENDENCY
        cache = getattr(warrant_stage, "cache", None)
        if subkey == "warrant.max_age_seconds":
            return (
                float(cache.max_age_seconds)
                if cache is not None
                else MISSING_DEPENDENCY
            )
        if subkey == "warrant.fetch_timeout_seconds":
            return (
                float(cache.fetch_timeout_seconds)
                if cache is not None
                else MISSING_DEPENDENCY
            )
        if subkey == "warrant.jurisdiction":
            return str(getattr(warrant_stage, "_jurisdiction", ""))
        norm_id = subkey[len("norm_binding.") :]
        for binding in getattr(warrant_stage, "_bindings", ()):
            if getattr(binding, "norm_id", None) == norm_id:
                return {
                    "value": binding.value,
                    "governing_version": binding.governing_version,
                    "threshold_path": binding.threshold_path,
                    "requires_warrant": binding.requires_warrant,
                }
        return MISSING_DEPENDENCY

    if subkey.startswith("classifier."):
        clf = components.classifier
        if subkey == "classifier.confidence_threshold":
            return float(clf._confidence_threshold)
        if subkey == "classifier.defer_enabled":
            return bool(clf._defer_enabled)
        if subkey == "classifier.narrow_enabled":
            return bool(clf._narrow_enabled)

    return MISSING_DEPENDENCY


def resolve_governor_dependency(governor: Any, key: str) -> Any:
    """Resolve what a live request on ``governor`` would evaluate ``key`` under."""
    if key == MALFORMED_SLICE_KEY:
        return MISSING_DEPENDENCY
    with suspend_dependency_capture():
        if key.startswith(THRESHOLDS_PREFIX):
            dot_path = key[len(THRESHOLDS_PREFIX) :]
            try:
                from src.gateway.governance.schemas.thresholds import (
                    resolve_current_thresholds,
                )

                return resolve_dot_dependency(resolve_current_thresholds(), dot_path)
            except Exception:
                return MISSING_DEPENDENCY
        if key.startswith(CONTROL_PREFIX):
            from src.gateway.governance.constants import (
                ControlRegistry,
                GovernanceControl,
            )

            ctrl_id = key[len(CONTROL_PREFIX) :]
            try:
                ctrl = GovernanceControl(ctrl_id)
            except ValueError:
                return MISSING_DEPENDENCY
            return ControlRegistry().get_mapping_safe(ctrl)
        if key.startswith(ASSEMBLED_PREFIX):
            return _resolve_governor_assembled_dependency(
                governor, key[len(ASSEMBLED_PREFIX) :]
            )
    return MISSING_DEPENDENCY


async def enforce_post_hitl_dependency_drift(
    governor: Any,
    action: str,
    evaluated: dict[str, Any],
    approval: Any,
    span: Any,
) -> None:
    """Refuse and spend ``approval`` if any recorded dependency drifted."""
    dep_slice = getattr(approval, "dependency_slice", None)
    if not dep_slice:
        return
    drifted = diff_dependency_slice(
        dep_slice, lambda key: resolve_governor_dependency(governor, key)
    )
    if not drifted:
        return
    from src.gateway.governance.governor.errors import GovernanceError
    from src.gateway.governance.governor.governor import (
        _approval_drift,
        _spend_refused,
    )
    from src.gateway.governance.governor.verdicts import handle_deny

    span.set_attribute("toctou.dependency_drift", True)
    span.set_attribute("toctou.drifted_dependencies", sorted(drifted.keys()))
    await _spend_refused(approval, evaluated)
    span.set_attribute("toctou.approval_spent", True)
    components = governor.components
    stages = governor.stages
    await handle_deny(
        action,
        evaluated,
        [
            _approval_drift(
                "dependent governance configuration changed while "
                f"awaiting approval ({', '.join(sorted(drifted))}); "
                "approve the request afresh"
            )
        ],
        [],
        {
            "approval_id": approval.approval_id,
            "classification_reason": "approval_context_drift",
            "drifted_dependencies": {
                k: {
                    "approved": before,
                    "current": (
                        None
                        if after is MISSING_DEPENDENCY
                        else freeze_dependency_value(after)
                    ),
                }
                for k, (before, after) in sorted(drifted.items())
            },
        },
        evaluated_param_specs=components.evaluated_param_specs,
        evaluated_stages=(),
        skipped_stages=tuple(s.name for s in stages),
    )
    raise GovernanceError(
        f"handle_deny returned without raising; refusing {action}"
    )  # fail closed
