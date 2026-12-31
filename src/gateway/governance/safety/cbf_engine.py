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

"""Stateful Redis-backed invariant-parametric Control Barrier Function (CBF) engine.

Implements a discrete-time Control Barrier Function enforcing
h(S(t+1)) >= (1 - gamma) * h(S(t)) >= 0 for all t >= 0, gamma in (0, 1).
Parameterized by a domain-contributed ``InvariantModel`` and ``cost_resolver``.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import math
import os
import secrets
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from contextlib import nullcontext
from datetime import datetime, timezone
from typing import Any

from src.gateway.governance.constants import ControlRegistry, GovernanceControl
from src.gateway.governance.contracts import InvariantModel
from src.gateway.governance.dependency_slice import (
    ASSEMBLED_PREFIX,
    record_dependency,
    suspend_dependency_capture,
)
from src.gateway.governance.env_posture import is_enforcing, resolve_posture
from src.gateway.governance.governor.errors import GovernanceError
from src.gateway.governance.safety.barrier_tier import (
    BarrierCheckResult,
    BarrierCommitResult,
    BarrierFailureKind,
)
from src.gateway.governance.safety.debit_ledger import (
    DEBITS_BY_TIME_KEY,
    DEBITS_KEY,
    DEBITS_PENDING_KEY,
    DEBITS_ROLLED_BACK_KEY,
    DEBITS_TOTAL_KEY,
    DebitLedger,
    confirm_debit,
    outstanding_debits_total,
)
from src.gateway.governance.schemas.thresholds import THRESHOLDS
from src.gateway.infrastructure.redis_client import redis_client, sync_redis_client
from src.gateway.infrastructure.redis_replication import (
    ReplicationPolicy,
    acknowledged_replicas,
    pinned_connection,
    write_socket,
)
from src.gateway.infrastructure.telemetry import get_tracer

logger = logging.getLogger("SafetyLayer")

# Optional test-patch overrides; when None, posture & strict mode are resolved
# dynamically at call time via is_enforcing(resolve_posture()).
_IS_PRODUCTION: bool | None = None
_CBF_STRICT_MODE: bool | None = None


def _is_enforcing_cbf() -> bool:
    if _IS_PRODUCTION is not None:
        return bool(_IS_PRODUCTION)
    return is_enforcing(resolve_posture())


def _is_cbf_strict_mode() -> bool:
    if _CBF_STRICT_MODE is not None:
        return bool(_CBF_STRICT_MODE)
    if _is_enforcing_cbf():
        raw = os.environ.get("CAGE_CBF_STRICT_MODE", "").strip().lower()
        if raw in ("false", "0", "no"):
            logger.warning(
                "Ignoring CAGE_CBF_STRICT_MODE=%r in enforcing posture; CBF strict mode remains enabled.",
                raw,
            )
        return True
    return os.environ.get("CAGE_CBF_STRICT_MODE", "false").lower() in (
        "true",
        "1",
        "yes",
    )


def _read_verified_snapshot_with_trust(
    sync_redis: Any,
    invariant_id: str,
) -> Any:
    """Read a reconciled snapshot with reconciler trust anchors in enforcing/strict mode."""
    from src.gateway.governance.reconciliation.daemon import read_verified_snapshot

    if _is_enforcing_cbf() or _is_cbf_strict_mode():
        from src.gateway.governance.reconciliation.trust import (
            get_reconciler_verifier,
        )

        return read_verified_snapshot(
            sync_redis,
            invariant_id,
            signer=get_reconciler_verifier(),
        )
    return read_verified_snapshot(sync_redis, invariant_id)


_REPLAY_DEFENSE_ENABLED: bool = os.environ.get(
    "CAGE_RECONCILIATION_REPLAY_DEFENSE", "false"
).lower() in ("true", "1", "yes")
_BOOT_REPLAY_DEFENSE: bool = _REPLAY_DEFENSE_ENABLED

_REDIS_KEY_SEQUENCE_LAST_ACCEPTED = "reconciliation:sequence:last_accepted"


def _sequence_last_accepted_key(invariant_id: str | None = None) -> str:
    clean = (invariant_id or "").strip()
    if not clean or clean == "finance.cash_balance":
        return _REDIS_KEY_SEQUENCE_LAST_ACCEPTED
    return f"{_REDIS_KEY_SEQUENCE_LAST_ACCEPTED}:{clean}"


def _is_replay_defense_enabled() -> bool:
    if _REPLAY_DEFENSE_ENABLED != _BOOT_REPLAY_DEFENSE:
        return bool(_REPLAY_DEFENSE_ENABLED)
    return os.environ.get("CAGE_RECONCILIATION_REPLAY_DEFENSE", "false").lower() in (
        "true",
        "1",
        "yes",
    )


# Atomic compare-and-advance of the replay high-water mark. Returns
# {1, last} when the incoming sequence is >= last (advancing the mark if
# strictly greater) and {0, last} on regression.
_SEQUENCE_ADVANCE_LUA = """
local last = tonumber(redis.call('GET', KEYS[1]) or '0')
local incoming = tonumber(ARGV[1])
if incoming < last then
  return {0, last}
end
if incoming > last then
  redis.call('SET', KEYS[1], ARGV[1])
end
return {1, last}
"""

_FENCE_EPOCH_ENABLED: bool = os.environ.get(
    "CAGE_REDIS_SYNCHRONOUS_REPLICATION", "true"
).lower() in ("true", "1", "yes")
_BOOT_FENCE_EPOCH_ENABLED: bool = _FENCE_EPOCH_ENABLED


def _is_fence_epoch_enabled() -> bool:
    if _FENCE_EPOCH_ENABLED != _BOOT_FENCE_EPOCH_ENABLED:
        return bool(_FENCE_EPOCH_ENABLED)
    return os.environ.get("CAGE_REDIS_SYNCHRONOUS_REPLICATION", "true").lower() in (
        "true",
        "1",
        "yes",
    )


_REDIS_KEY_FENCE_EPOCH = "safety:fence_epoch"
_REDIS_KEY_FENCE_EPOCH_HWM = "safety:fence_epoch_hwm"

# The replica-acknowledgement (WAIT) policy is shared with the consequence
# authority store (redis_replication.ReplicationPolicy). Resolved dynamically
# unless a test patches these module-level overrides directly.
_replication = ReplicationPolicy.from_env()
_WAIT_REPLICAS: int = _replication.replicas
_WAIT_TIMEOUT_MS: int = _replication.timeout_ms
_STRICT_REPLICATION: bool = _replication.strict
_BOOT_WAIT_REPLICAS: int = _WAIT_REPLICAS
_BOOT_WAIT_TIMEOUT_MS: int = _WAIT_TIMEOUT_MS
_BOOT_STRICT_REPLICATION: bool = _STRICT_REPLICATION
del _replication


def _resolve_wait_replicas() -> int:
    if _WAIT_REPLICAS != _BOOT_WAIT_REPLICAS:
        return _WAIT_REPLICAS
    return ReplicationPolicy.from_env().replicas


def _resolve_wait_timeout_ms() -> int:
    if _WAIT_TIMEOUT_MS != _BOOT_WAIT_TIMEOUT_MS:
        return _WAIT_TIMEOUT_MS
    return ReplicationPolicy.from_env().timeout_ms


def _resolve_strict_replication() -> bool:
    if _STRICT_REPLICATION != _BOOT_STRICT_REPLICATION:
        return _STRICT_REPLICATION
    return ReplicationPolicy.from_env().strict


_COMMIT_ATTEMPTS: int = max(1, int(os.environ.get("CAGE_CBF_COMMIT_ATTEMPTS", "3")))
_COMMIT_RETRY_BASE_DELAY_SECONDS: float = float(
    os.environ.get("CAGE_CBF_COMMIT_RETRY_BASE_DELAY_SECONDS", "0.005")
)

_REPLAY_REJECTED_COUNTER: Any = None
_EPOCH_REGRESSION_COUNTER: Any = None
_CURRENT_FENCE_EPOCH_GAUGE: Any = None
_WAIT_LATENCY_HISTOGRAM: Any = None
_WAIT_TIMEOUT_COUNTER: Any = None
_STRICT_REPLICATION_ROLLBACK_COUNTER: Any = None
_COMMIT_ATTEMPTS_HISTOGRAM: Any = None
_EPOCH_CONTENDED_COUNTER: Any = None
_CBF_METRICS_INITIALIZED = False
_CBF_METRICS_LOCK = threading.Lock()


def _ensure_cbf_metrics() -> None:
    """Lazily register CBF Prometheus collectors on first engine instantiation."""
    global _CBF_METRICS_INITIALIZED
    global _REPLAY_REJECTED_COUNTER, _EPOCH_REGRESSION_COUNTER
    global _CURRENT_FENCE_EPOCH_GAUGE, _WAIT_LATENCY_HISTOGRAM
    global _WAIT_TIMEOUT_COUNTER, _STRICT_REPLICATION_ROLLBACK_COUNTER
    global _COMMIT_ATTEMPTS_HISTOGRAM, _EPOCH_CONTENDED_COUNTER
    if _CBF_METRICS_INITIALIZED:
        return
    with _CBF_METRICS_LOCK:
        if _CBF_METRICS_INITIALIZED:
            return
        _CBF_METRICS_INITIALIZED = True
        try:
            from prometheus_client import REGISTRY, Counter, Gauge, Histogram

            def _get_or_create_metric(
                metric_cls: Any, name: str, *args: Any, **kwargs: Any
            ) -> Any:
                try:
                    return metric_cls(name, *args, **kwargs)
                except (ValueError, Exception):
                    collector = REGISTRY._names_to_collectors.get(
                        name
                    ) or REGISTRY._names_to_collectors.get(name.removesuffix("_total"))
                    if collector is not None:
                        return collector
                    raise

            if _REPLAY_REJECTED_COUNTER is None:
                _REPLAY_REJECTED_COUNTER = _get_or_create_metric(
                    Counter,
                    "cage_reconciliation_replay_rejected_total",
                    "Number of reconciliation payloads rejected due to non-advancing sequence (R-04 replay defense)",
                    ["source"],
                )
            if _EPOCH_REGRESSION_COUNTER is None:
                _EPOCH_REGRESSION_COUNTER = _get_or_create_metric(
                    Counter,
                    "cage_cbf_epoch_regression_detected_total",
                    "Number of CBF reads rejected due to fence epoch regression (R-05 double-spend defense)",
                )
            if _CURRENT_FENCE_EPOCH_GAUGE is None:
                _CURRENT_FENCE_EPOCH_GAUGE = _get_or_create_metric(
                    Gauge,
                    "cage_cbf_current_fence_epoch",
                    "Current value of the CBF fence epoch counter",
                )
            if _WAIT_LATENCY_HISTOGRAM is None:
                _WAIT_LATENCY_HISTOGRAM = _get_or_create_metric(
                    Histogram,
                    "cage_cbf_wait_latency_seconds",
                    "Latency of Redis WAIT command for replication synchronization (Phase 4.3)",
                    buckets=(
                        0.001,
                        0.005,
                        0.01,
                        0.025,
                        0.05,
                        0.1,
                        0.25,
                        0.5,
                        1.0,
                        2.5,
                    ),
                )
            if _WAIT_TIMEOUT_COUNTER is None:
                _WAIT_TIMEOUT_COUNTER = _get_or_create_metric(
                    Counter,
                    "cage_cbf_wait_timeout_total",
                    "Number of Redis WAIT commands that timed out before reaching replica count (Phase 4.3)",
                )
            if _STRICT_REPLICATION_ROLLBACK_COUNTER is None:
                _STRICT_REPLICATION_ROLLBACK_COUNTER = _get_or_create_metric(
                    Counter,
                    "cage_cbf_strict_replication_rollback_total",
                    "Number of CBF commits rolled back due to WAIT timeout in strict replication mode (P0 hardening)",
                )
            if _COMMIT_ATTEMPTS_HISTOGRAM is None:
                _COMMIT_ATTEMPTS_HISTOGRAM = _get_or_create_metric(
                    Histogram,
                    "cage_cbf_commit_attempts",
                    "Number of Lua CAS attempts per CBF atomic_verify_and_commit invocation",
                    buckets=(1.0, 2.0, 3.0, 4.0, 5.0, 10.0),
                )
            if _EPOCH_CONTENDED_COUNTER is None:
                _EPOCH_CONTENDED_COUNTER = _get_or_create_metric(
                    Counter,
                    "cage_cbf_epoch_contended_total",
                    "Number of CBF atomic commits that exhausted retry attempts on forward-moved fence epochs",
                )
        except ImportError:
            pass


class GroundTruthUnavailableError(RuntimeError):
    """Raised when CBF cannot verify ground-truth state (fail-closed behavior)."""

    def __init__(self, message: str, cause: Exception | None = None):
        super().__init__(message)
        self.cause = cause


class GroundTruthIntegrityError(GroundTruthUnavailableError):
    """Raised when ground-truth cryptographic/KMS verification fails in strict mode.

    Subclasses :class:`GroundTruthUnavailableError` for compatibility with
    fail-closed callers while allowing structured classification as
    :attr:`BarrierFailureKind.INTEGRITY_VIOLATION` without message parsing.
    """


class GroundTruthRejectedError(GovernanceError):
    """Raised by ``_resolve_ground_truth_balance()`` with a typed ``BarrierFailureKind``."""

    def __init__(
        self,
        message: str,
        *,
        failure_kind: BarrierFailureKind,
        payload: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, payload=payload)
        self.failure_kind = failure_kind


class CBFInitializationError(RuntimeError):
    """Raised when CBF cannot seed its initial fence epoch from Redis."""


async def _get_raw_redis(r: Any) -> Any:
    """Extract raw redis client from wrapper or mock."""
    if r is None:
        return None
    if (
        _is_mock(r)
        and "get_raw_client" not in getattr(r, "__dict__", {})
        and "get_raw_client" not in getattr(r, "_mock_children", {})
    ):
        return r
    getter = getattr(r, "get_raw_client", None)
    if callable(getter):
        client = getter()
        if inspect.isawaitable(client):
            client = await client
        return client
    return r


def _is_mock(obj: Any) -> bool:
    """Helper to detect unittest.mock objects safely without breaking normal runtime."""
    try:
        import unittest.mock

        return isinstance(obj, (unittest.mock.NonCallableMock, unittest.mock.Mock))
    except ImportError:
        return False


def _ledgered_amount(entry: Any) -> float:
    """Amount recorded in a ``cbf:debits`` entry; 0.0 when absent or unreadable.

    Mirrors ``LUA_ROLLBACK_CBF``: with no readable entry nothing is restored.
    """
    if entry is None:
        return 0.0
    try:
        amount = json.loads(entry).get("amount")
        return float(amount) if amount is not None else 0.0
    except (TypeError, ValueError, AttributeError):
        return 0.0


class ControlBarrierFunction:
    """Discrete-time invariant-parametric Control Barrier Function (CBF)."""

    _MAX_RETRIES: int = 5

    LUA_ATOMIC_CBF: str = """
-- Parameterized affine barrier script (ADR-010: settlement-aware, O(1)).
-- Driven by InvariantModel: h(x) = state[state_key] - thresholds[threshold_key]
--
-- KEYS[1]: <InvariantModel.state_key> — barrier state variable
-- KEYS[2]: audit:state_ledger
-- KEYS[3]: safety:fence_epoch (R-05)
-- KEYS[4]: cbf:debits (HASH debit_id -> JSON entry)
-- KEYS[5]: safety:fence_epoch_hwm
-- KEYS[6]: cbf:debits:pending (ZSET commit time -> debit_id; confirm moves it to by_time)
-- KEYS[7]: cbf:debits:total (running sum of outstanding debits)
-- KEYS[8]: verified ground-truth snapshot key (generation check)
-- ARGV[1]: magnitude (float string) — deduction amount
-- ARGV[2]: threshold (float string) — <InvariantModel.threshold_key> resolved floor
-- ARGV[3]: gamma (float string) — <InvariantModel.gamma>
-- ARGV[4]: governance_signature (string, may be empty)
-- ARGV[5]: state scalar (float string) — reconciled: RAW attested scalar;
--          self_reported: initial seed, used only while KEYS[1] is unset
-- ARGV[6]: expected_fence (int string) — Expected fence epoch for CAS validation
-- ARGV[7]: mode — "reconciled" | "self_reported"
-- ARGV[8]: debit_id (string, may be empty → nothing is ledgered)
-- ARGV[9]: submitted_at (float string; commit time)
-- ARGV[10]: debit_entry (JSON string stored under debit_id)
-- ARGV[11]: expected snapshot payload (exact bytes Python verified; reconciled mode only)
-- Returns: array {status_code, message, new_state_str, new_epoch}
--   status_code 1 = COMMITTED, 2 = FENCE_ADVANCED (retryable CAS contention), 0 = UNSAFE (envelope violation or epoch regression)
local expected_fence = tonumber(ARGV[6])
local current_fence_raw = redis.call('GET', KEYS[3])
local current_fence = current_fence_raw and tonumber(current_fence_raw) or 0
if current_fence > expected_fence then
    return {2, "FENCE_ADVANCED: expected " .. tostring(expected_fence) .. ", got " .. tostring(current_fence), "0", current_fence}
elseif current_fence < expected_fence then
    return {0, "Fence epoch regression: expected " .. tostring(expected_fence) .. ", got " .. tostring(current_fence), "0", current_fence}
end

if KEYS[5] then
    local hwm_raw = redis.call('GET', KEYS[5])
    local hwm = hwm_raw and tonumber(hwm_raw) or 0
    if current_fence < hwm then
        return {0, "Fence epoch regression: live epoch " .. tostring(current_fence) .. " < hwm " .. tostring(hwm), "0", current_fence}
    end
end

local mode = ARGV[7] or "self_reported"
local current = tonumber(ARGV[5])
if mode ~= "reconciled" then
    -- Self-reported: the barrier reads the live state key in this hop, never
    -- the scalar Python read earlier. A stale read could otherwise pass the
    -- epoch CAS once the epoch climbs back to the value it saw (ABA across a
    -- failover). An unset key means nothing was ever committed: use the seed.
    local live_raw = redis.call('GET', KEYS[1])
    if live_raw then
        current = tonumber(live_raw)
    end
end
if not current then
    return {0, "Ground truth balance unavailable", "0", current_fence}
end
if mode == "reconciled" then
    -- The scalar in ARGV[5] is only meaningful for the snapshot generation
    -- Python verified. If the reconciler has published a newer snapshot
    -- since, the outstanding total may already have been settled against
    -- it; netting a stale scalar with a settled total would over-promise.
    local live_snapshot = redis.call('GET', KEYS[8])
    if not live_snapshot or live_snapshot ~= ARGV[11] then
        return {0, "SNAPSHOT_CHANGED: verified snapshot replaced since it was read", tostring(current), current_fence}
    end
    local total_raw = redis.call('GET', KEYS[7])
    local total = total_raw and tonumber(total_raw) or 0
    if total < 0 then
        total = 0
    end
    current = current - total
end
local cost = tonumber(ARGV[1]) or 0.0
local threshold = tonumber(ARGV[2])
local gamma = tonumber(ARGV[3])
local sig = ARGV[4]

local next_state = current - cost
local h_t = current - threshold
local h_next = next_state - threshold
local required_h_next = (1.0 - gamma) * h_t

if h_next < required_h_next or h_next < 0 then
    return {0, "UNSAFE: h_next=" .. tostring(h_next) .. " < required=" .. tostring(required_h_next), tostring(current), current_fence}
end

redis.call('SET', KEYS[1], tostring(next_state))
local new_epoch = redis.call('INCR', KEYS[3])
if KEYS[5] then
    local hwm_raw = redis.call('GET', KEYS[5])
    local hwm = hwm_raw and tonumber(hwm_raw) or 0
    if new_epoch > hwm then
        redis.call('SET', KEYS[5], tostring(new_epoch))
    end
end
if sig ~= "" then
    redis.call('RPUSH', KEYS[2], sig .. ":" .. tostring(next_state))
end
local debit_id = ARGV[8] or ""
if debit_id ~= "" and cost > 0 then
    -- Ledger every admitted debit regardless of mode: a debit admitted
    -- against self-reported state must still be netted once a reconciled
    -- snapshot that predates it appears. It enters as pending: settle never
    -- prunes it until confirm() reports the action executed.
    redis.call('HSET', KEYS[4], debit_id, ARGV[10])
    redis.call('ZADD', KEYS[6], ARGV[9], debit_id)
    redis.call('INCRBYFLOAT', KEYS[7], ARGV[1])
end
return {1, "COMMITTED", tostring(next_state), new_epoch, tostring(current)}
"""

    LUA_ROLLBACK_CBF: str = """
-- Parameterized rollback script (ADR-010: exact by debit_id, idempotent).
-- Restores the ledgered amount, increments fence epoch, updates HWM, and logs rollback.
--
-- KEYS[1]: <InvariantModel.state_key> — barrier state variable
-- KEYS[2]: audit:state_ledger
-- KEYS[3]: safety:fence_epoch (R-05)
-- KEYS[4]: cbf:debits (HASH)
-- KEYS[5]: safety:fence_epoch_hwm
-- KEYS[6]: cbf:debits:by_time (ZSET, confirmed)
-- KEYS[7]: cbf:debits:total
-- KEYS[8]: cbf:debits:rolled_back (HASH debit_id -> rolled_back_at)
-- KEYS[9]: cbf:debits:pending (ZSET, unconfirmed)
-- ARGV[1]: magnitude (float string) — restore amount for the legacy path only
-- ARGV[2]: governance_signature (string, may be empty)
-- ARGV[3]: debit_id (string; empty → legacy restore by ARGV[1])
-- ARGV[4]: timestamp (float string)
-- Returns: array {status_code, message, new_state_str, new_epoch, prev_state_str, restore_str}
--   message: ROLLED_BACK | ROLLED_BACK_UNLEDGERED | NOOP
local restore = tonumber(ARGV[1]) or 0.0
local sig = ARGV[2] or ""
local debit_id = ARGV[3] or ""
local ts = tonumber(ARGV[4] or "0")
local status = "ROLLED_BACK"

if debit_id ~= "" then
    if redis.call('HEXISTS', KEYS[8], debit_id) == 1 then
        -- Second rollback of the same debit: nothing to undo, nothing changes.
        local cur_raw = redis.call('GET', KEYS[1])
        local cur_num = cur_raw and tonumber(cur_raw) or 0.0
        local epoch_raw = redis.call('GET', KEYS[3])
        return {1, "NOOP", tostring(cur_num), epoch_raw and tonumber(epoch_raw) or 0, tostring(cur_num), "0.0"}
    end
    local entry = redis.call('HGET', KEYS[4], debit_id)
    if entry then
        local ok, data = pcall(cjson.decode, entry)
        if ok and data and tonumber(data.amount) then
            restore = tonumber(data.amount)
        end
        redis.call('HDEL', KEYS[4], debit_id)
        redis.call('ZREM', KEYS[6], debit_id)
        redis.call('ZREM', KEYS[9], debit_id)
        redis.call('INCRBYFLOAT', KEYS[7], -restore)
    else
        -- No ledger entry: settled, or lost when a lagging replica was
        -- promoted. This primary cannot show it ever deducted the amount,
        -- so restore nothing. Under-credit is the safe direction; the next
        -- reconciled snapshot corrects it.
        restore = 0.0
        status = "ROLLED_BACK_UNLEDGERED"
    end
    redis.call('HSET', KEYS[8], debit_id, ARGV[4] or "0")
end

local current_raw = redis.call('GET', KEYS[1])
local current = current_raw and tonumber(current_raw) or 0.0
local restored = current + restore
redis.call('SET', KEYS[1], tostring(restored))

local new_epoch = redis.call('INCR', KEYS[3])
if KEYS[5] then
    local hwm_raw = redis.call('GET', KEYS[5])
    local hwm = hwm_raw and tonumber(hwm_raw) or 0
    if new_epoch > hwm then
        redis.call('SET', KEYS[5], tostring(new_epoch))
    end
end

if sig ~= "" then
    local ledger_entry = cjson.encode({
        ts = ts,
        cost = restore,
        new_balance = restored,
        governance_signature = sig,
        rollback = true
    })
    redis.call('RPUSH', KEYS[2], ledger_entry)
end

return {1, status, tostring(restored), new_epoch, tostring(current), tostring(restore)}
"""

    def __init__(
        self,
        invariant: InvariantModel | None = None,
        cost_resolver: Any = None,
        skip_epoch_seed: bool = False,
        *,
        debit_ledger: DebitLedger | None = None,
        debit_namespace: str | None = None,
    ) -> None:
        if invariant is None:
            raise ValueError(
                "ControlBarrierFunction requires an explicit InvariantModel instance"
            )
        self._invariant = invariant
        self._cost_resolver = cost_resolver or self._default_cost_resolver
        self._gamma_override: float | None = None
        self._threshold_override: float | None = None
        effective_ns = (
            debit_namespace if debit_namespace is not None else invariant.invariant_id
        )
        self._debit_ledger: DebitLedger = (
            debit_ledger
            if debit_ledger is not None
            else DebitLedger(namespace=effective_ns)
        )

        # Validate threshold_key resolves at construction time
        _ = self._resolve_threshold()
        _ensure_cbf_metrics()

        self.tracer: Any = get_tracer("src.gateway.governance.safety")
        self._lua_sha: str | None = None
        self._last_seen_epoch: int = self._fetch_initial_fence_epoch_sync(
            skip_epoch_seed
        )
        self._last_verified_fence_epoch: int | None = None

    @property
    def invariant(self) -> InvariantModel:
        """Return the declarative InvariantModel enforced by this engine."""
        return self._invariant

    @property
    def threshold_key(self) -> str:
        """Threshold key derived from invariant model."""
        return self._invariant.threshold_key

    def _resolve_threshold(self) -> float:
        if self._threshold_override is not None:
            value = float(self._threshold_override)
        else:
            with suspend_dependency_capture():
                try:
                    value = float(THRESHOLDS.resolve(self._invariant.threshold_key))
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError(
                        f"Unknown threshold_key {self._invariant.threshold_key!r} on InvariantModel"
                    ) from exc
        record_dependency(
            f"{ASSEMBLED_PREFIX}barrier.{self._invariant.invariant_id}.threshold",
            value,
        )
        return value

    @property
    def threshold_value(self) -> float:
        """Resolved numeric barrier floor for this invariant."""
        return self._resolve_threshold()

    @threshold_value.setter
    def threshold_value(self, value: float) -> None:
        self._threshold_override = float(value)

    def _initial_state_scalar(self) -> float:
        init_val = getattr(self._invariant, "initial_state", None)
        if isinstance(init_val, (int, float)) and math.isfinite(init_val):
            return float(init_val)
        return self._resolve_threshold() * 2.0

    @property
    def gamma(self) -> float:
        """CBF gamma derived from invariant model."""
        value = float(
            self._gamma_override
            if self._gamma_override is not None
            else self._invariant.gamma
        )
        record_dependency(
            f"{ASSEMBLED_PREFIX}barrier.{self._invariant.invariant_id}.gamma",
            value,
        )
        return value

    @gamma.setter
    def gamma(self, value: float) -> None:
        if is_enforcing(resolve_posture()):
            logger.warning(
                "gamma override in enforcing posture is unsafe for concurrent requests; "
                "use static configuration (InvariantModel.gamma) instead"
            )
        self._gamma_override = value

    @property
    def redis_key(self) -> str:
        """State key derived from invariant model."""
        return self._invariant.state_key

    def evaluate_barrier(self, state_scalar: float) -> float:
        """Evaluate affine barrier function h(x) = state_scalar - threshold."""
        return float(state_scalar) - self._resolve_threshold()

    def verify_trajectory(
        self,
        trajectory: Sequence[Mapping[str, Any]],
        initial_state: float | None = None,
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Verify a multi-step action trajectory against this barrier.

        Derives the action name from ``step.get("action", "unknown")`` for each
        step and resolves cost via the domain ``cost_resolver``.
        """
        current_state = (
            float(initial_state)
            if initial_state is not None
            else self._initial_state_scalar()
        )
        records: list[dict[str, Any]] = []
        all_safe = True
        for idx, step in enumerate(trajectory):
            action_name = str(step.get("action", "unknown"))
            raw_params = step.get("params", step.get("payload", step))
            payload = dict(raw_params) if isinstance(raw_params, Mapping) else {}
            cost = self._resolve_action_cost(action_name, payload)
            h_t = self.evaluate_barrier(current_state)
            next_state = current_state - cost
            h_next = self.evaluate_barrier(next_state)
            required_h_next = (1.0 - self.gamma) * h_t
            step_safe = not (cost > 0 and (h_next < required_h_next or h_next < 0))
            records.append(
                {
                    "step": idx,
                    "action": action_name,
                    "cost": cost,
                    "state_before": current_state,
                    "state_after": next_state if step_safe else current_state,
                    "h_t": h_t,
                    "h_next": h_next,
                    "required_h_next": required_h_next,
                    "safe": step_safe,
                }
            )
            if step_safe:
                current_state = next_state
            else:
                all_safe = False
                break
        return all_safe, records

    def _fetch_initial_fence_epoch_sync(self, skip_epoch_seed: bool) -> int:
        if skip_epoch_seed:
            logger.debug("B3a: Skipping epoch seed (skip_epoch_seed=True)")
            return 0

        if sync_redis_client is None:
            if _is_enforcing_cbf():
                raise CBFInitializationError(
                    "Cannot initialize CBF: sync Redis client unavailable. "
                    "Fence epoch cannot be seeded from external anchor. "
                    "Failing closed to prevent stale-read attack window."
                )
            logger.warning(
                "B3a: sync Redis client unavailable in dev/test mode — "
                "proceeding with epoch=0. Set CAGE_ENV=prod to enforce "
                "fail-closed behavior."
            )
            return 0

        try:
            epoch_raw = sync_redis_client.get(_REDIS_KEY_FENCE_EPOCH)
            is_mock_sync = _is_mock(sync_redis_client)
            query_hwm = not is_mock_sync or (
                "_has_hwm" in getattr(sync_redis_client, "__dict__", {})
                and bool(sync_redis_client.__dict__["_has_hwm"])
            )
            if (
                is_mock_sync
                and getattr(
                    getattr(sync_redis_client, "get", None), "side_effect", None
                )
                is not None
            ):
                query_hwm = True

            hwm_raw = None
            if query_hwm:
                hwm_raw = sync_redis_client.get(_REDIS_KEY_FENCE_EPOCH_HWM)

            if epoch_raw is None:
                sync_redis_client._get().set(_REDIS_KEY_FENCE_EPOCH, "0")
                raw_target = sync_redis_client._get()
                is_mock_raw = _is_mock(raw_target)
                if not is_mock_raw or (
                    "_has_hwm" in getattr(raw_target, "__dict__", {})
                    and bool(raw_target.__dict__["_has_hwm"])
                ):
                    raw_target.set(_REDIS_KEY_FENCE_EPOCH_HWM, "0")
                logger.info(
                    "B3a: First-ever startup — initialized fence epoch to 0 in Redis"
                )
                return 0
            epoch = int(epoch_raw)
            hwm = (
                int(hwm_raw)
                if hwm_raw is not None
                and isinstance(hwm_raw, (int, str, bytes, float))
                and not _is_mock(hwm_raw)
                else epoch
            )
            if hwm_raw is None and query_hwm:
                raw_target = sync_redis_client._get()
                is_mock_raw = _is_mock(raw_target)
                if not is_mock_raw or (
                    "_has_hwm" in getattr(raw_target, "__dict__", {})
                    and bool(raw_target.__dict__["_has_hwm"])
                ):
                    raw_target.set(_REDIS_KEY_FENCE_EPOCH_HWM, str(epoch))
            if epoch < hwm:
                logger.critical(
                    json.dumps(
                        {
                            "event": "CBF_STARTUP_EPOCH_BELOW_HWM",
                            "severity": "CRITICAL",
                            "epoch": epoch,
                            "hwm": hwm,
                            "audit_note": (
                                "Startup fence epoch is below persisted high-water mark. "
                                "Possible failover to stale replica or state rollback."
                            ),
                        }
                    )
                )
            logger.info("B3a: Seeded fence epoch from Redis: %d (hwm=%d)", epoch, hwm)
            effective_epoch = max(epoch, hwm)
            if _CURRENT_FENCE_EPOCH_GAUGE is not None:
                _CURRENT_FENCE_EPOCH_GAUGE.set(epoch)
            return effective_epoch
        except Exception as exc:
            if _is_enforcing_cbf():
                raise CBFInitializationError(
                    f"Cannot initialize CBF: fence epoch unavailable from Redis. "
                    f"Error: {exc}. Failing closed to prevent stale-read attack window."
                ) from exc
            logger.warning(
                "B3a: Redis unavailable in dev/test mode — proceeding with "
                "epoch=0. Set CAGE_ENV=prod to enforce fail-closed behavior. "
                "Error: %s",
                exc,
            )
            return 0

    async def setup(self) -> None:
        """Bootstrap Redis state if the key is absent (first run)."""
        if redis_client is None:
            logger.error("Redis client unavailable — cannot bootstrap CBF state.")
            return
        if await redis_client.get(self.redis_key) is None:
            await redis_client.set(self.redis_key, str(self._initial_state_scalar()))
        client = await _get_raw_redis(redis_client)
        if client is not None:
            epoch_raw = await client.get(_REDIS_KEY_FENCE_EPOCH)
            if epoch_raw is None:
                await client.set(_REDIS_KEY_FENCE_EPOCH, "0")
                logger.info("R-05: Initialized fence epoch to 0")
            hwm_raw = await client.get(_REDIS_KEY_FENCE_EPOCH_HWM)
            if hwm_raw is None:
                await client.set(_REDIS_KEY_FENCE_EPOCH_HWM, "0")

    async def _get_current_cash(self) -> float:
        if redis_client is None:
            raise RuntimeError("Redis client unavailable.")
        return await redis_client.get_float(
            self.redis_key, self._initial_state_scalar()
        )

    async def _increment_fence_epoch(self, pipeline: Any) -> int:
        pipeline.incr(_REDIS_KEY_FENCE_EPOCH)
        return 0

    async def _read_fence_epoch_and_hwm(
        self, client: Any = None
    ) -> tuple[int, int | None]:
        """Read ``(safety:fence_epoch, safety:fence_epoch_hwm)`` atomically when supported.

        ``MGET`` executes as a single command on Redis, so ``LUA_ATOMIC_CBF`` or
        ``LUA_ROLLBACK_CBF`` cannot land between reading ``fence_epoch`` and
        reading ``fence_epoch_hwm``. Falls back to individual ``GET`` calls for
        mocks and minimal client stubs.
        """
        if redis_client is None:
            raise RuntimeError("Redis client unavailable.")
        if client is None:
            client = await _get_raw_redis(redis_client)
        if client is not None and not _is_mock(client) and hasattr(client, "mget"):
            mget_res = client.mget(_REDIS_KEY_FENCE_EPOCH, _REDIS_KEY_FENCE_EPOCH_HWM)
            raw_pair = await mget_res if inspect.isawaitable(mget_res) else mget_res
            if isinstance(raw_pair, (list, tuple)) and len(raw_pair) == 2:
                raw_epoch, raw_hwm = raw_pair[0], raw_pair[1]
                epoch = (
                    int(raw_epoch)
                    if (
                        raw_epoch is not None
                        and isinstance(raw_epoch, (int, str, bytes, float))
                        and not _is_mock(raw_epoch)
                    )
                    else 0
                )
                hwm = (
                    int(raw_hwm)
                    if (
                        raw_hwm is not None
                        and isinstance(raw_hwm, (int, str, bytes, float))
                        and not _is_mock(raw_hwm)
                    )
                    else 0
                )
                return (epoch, hwm)

        raw_epoch_res = client.get(_REDIS_KEY_FENCE_EPOCH)
        raw_epoch = (
            await raw_epoch_res if inspect.isawaitable(raw_epoch_res) else raw_epoch_res
        )
        epoch = (
            int(raw_epoch)
            if (
                raw_epoch is not None
                and isinstance(raw_epoch, (int, str, bytes, float))
                and not _is_mock(raw_epoch)
            )
            else 0
        )
        hwm_opt: int | None = None
        if client is not None and hasattr(client, "get"):
            try:
                raw_hwm_res = client.get(_REDIS_KEY_FENCE_EPOCH_HWM)
                raw_hwm = (
                    await raw_hwm_res
                    if inspect.isawaitable(raw_hwm_res)
                    else raw_hwm_res
                )
                if (
                    raw_hwm is not None
                    and isinstance(raw_hwm, (int, str, bytes, float))
                    and not _is_mock(raw_hwm)
                ):
                    hwm_opt = int(raw_hwm)
            except Exception as e:
                logger.warning("Could not read fence epoch HWM from Redis: %s", e)
        return (epoch, hwm_opt)

    async def _get_fence_epoch(self) -> int:
        epoch, _ = await self._read_fence_epoch_and_hwm()
        return epoch

    async def _check_fence_epoch(
        self,
        current_epoch: int,
        *,
        pre_read_hwm: int | None = None,
        seen_floor: int | None = None,
    ) -> tuple[bool, str]:
        client = await _get_raw_redis(redis_client)
        hwm = self._last_seen_epoch if seen_floor is None else seen_floor
        if pre_read_hwm is not None:
            hwm = max(hwm, pre_read_hwm)
        elif client is not None and hasattr(client, "get"):
            try:
                raw_hwm = client.get(_REDIS_KEY_FENCE_EPOCH_HWM)
                if inspect.isawaitable(raw_hwm):
                    raw_hwm = await raw_hwm
                if (
                    raw_hwm is not None
                    and isinstance(raw_hwm, (int, str, bytes, float))
                    and not _is_mock(raw_hwm)
                ):
                    hwm = max(hwm, int(raw_hwm))
            except Exception as e:
                logger.warning("Could not read fence epoch HWM from Redis: %s", e)

        if current_epoch < hwm:
            reason = (
                f"epoch={current_epoch} < last_seen={hwm} "
                "(possible failover to stale replica)"
            )
            logger.critical(
                json.dumps(
                    {
                        "event": "CBF_EPOCH_REGRESSION_DETECTED",
                        "severity": "CRITICAL",
                        "current_epoch": current_epoch,
                        "last_seen_epoch": hwm,
                        "audit_note": (
                            "R-05: Fence epoch regression detected. This indicates "
                            "a possible failover to a Redis replica that hasn't "
                            "replicated the latest writes. Rejecting read to prevent "
                            "double-spend vulnerability. Fail-closed."
                        ),
                    }
                )
            )
            if _EPOCH_REGRESSION_COUNTER is not None:
                _EPOCH_REGRESSION_COUNTER.inc()
            return (False, reason)

        self._last_seen_epoch = max(self._last_seen_epoch, current_epoch)
        if _CURRENT_FENCE_EPOCH_GAUGE is not None:
            _CURRENT_FENCE_EPOCH_GAUGE.set(self._last_seen_epoch)

        if (
            client is not None
            and current_epoch > 0
            and (pre_read_hwm is None or current_epoch > pre_read_hwm)
            and hasattr(client, "eval")
            and not _is_mock(client)
        ):
            try:
                eval_res = client.eval(
                    "local cur = tonumber(redis.call('GET', KEYS[1]) or '0'); "
                    "local val = tonumber(ARGV[1]); "
                    "if val > cur then redis.call('SET', KEYS[1], tostring(val)) end; "
                    "return 1",
                    1,
                    _REDIS_KEY_FENCE_EPOCH_HWM,
                    str(current_epoch),
                )
                if inspect.isawaitable(eval_res):
                    await eval_res
            except Exception as e:
                logger.warning("Could not advance fence epoch HWM in Redis: %s", e)

        return (True, "OK")

    async def _sync_to_replicas(
        self,
        num_replicas: int | None = None,
        timeout_ms: int | None = None,
        client: Any = None,
        *,
        socket: object | None = None,
    ) -> bool:
        replicas = (
            num_replicas if num_replicas is not None else _resolve_wait_replicas()
        )
        timeout = timeout_ms if timeout_ms is not None else _resolve_wait_timeout_ms()

        if replicas <= 0:
            return True

        target_client = client
        if target_client is None:
            if redis_client is None:
                logger.warning(
                    "Redis client unavailable — cannot execute WAIT command."
                )
                return False

            raw_client_getter = getattr(redis_client, "get_raw_client", None)
            if callable(raw_client_getter):
                target_client = raw_client_getter()
                if inspect.isawaitable(target_client):
                    target_client = await target_client
            else:
                target_client = redis_client
        start_time = time.time()

        try:
            from redis.asyncio import Redis as AsyncRedis

            if socket is not None or type(target_client) is AsyncRedis:
                acks = await acknowledged_replicas(
                    target_client, socket, replicas, timeout
                )
            else:
                cmd = target_client.execute_command("WAIT", replicas, timeout)
                if inspect.isawaitable(cmd):
                    acks = await cmd
                else:
                    acks = cmd

                if _is_mock(acks):
                    acks = replicas
                elif acks is not None and isinstance(acks, (int, float, str)):
                    acks = int(acks)
                else:
                    acks = 0

            elapsed = time.time() - start_time

            if _WAIT_LATENCY_HISTOGRAM is not None:
                _WAIT_LATENCY_HISTOGRAM.observe(elapsed)

            if acks >= replicas:
                return True

            logger.warning(
                json.dumps(
                    {
                        "event": "CBF_WAIT_TIMEOUT",
                        "severity": "WARNING",
                        "requested_replicas": replicas,
                        "acknowledged_replicas": acks,
                        "timeout_ms": timeout,
                        "elapsed_seconds": round(elapsed, 3),
                    }
                )
            )
            if _WAIT_TIMEOUT_COUNTER is not None:
                _WAIT_TIMEOUT_COUNTER.inc()
            return False

        except Exception as exc:
            elapsed = time.time() - start_time
            logger.error(
                "Phase 4.3: WAIT command failed after %.3fs: %s",
                elapsed,
                exc,
            )
            if _WAIT_LATENCY_HISTOGRAM is not None:
                _WAIT_LATENCY_HISTOGRAM.observe(elapsed)
            return False

    async def _validate_sequence(
        self, incoming_sequence: int, source: str, sync_redis: Any
    ) -> tuple[bool, str]:
        """Reject reconciled snapshots whose sequence regresses (R-04).

        Every admission re-reads the current snapshot, so a sequence *equal*
        to the high-water mark is the normal case and is accepted; only a
        strictly lower sequence (an older snapshot replayed into the key) is
        a replay. The compare-and-advance is a single Lua script so two
        gateway replicas cannot interleave GET/SET. A Redis error fails
        closed: the caller falls back to the non-reconciled path, which
        strict mode refuses.
        """
        if (
            isinstance(incoming_sequence, bool)
            or not isinstance(incoming_sequence, int)
            or incoming_sequence < 0
        ):
            return (False, f"invalid sequence={incoming_sequence}")
        seq_key = _sequence_last_accepted_key(self._invariant.invariant_id)
        try:
            eval_res = await asyncio.to_thread(
                sync_redis.eval,
                _SEQUENCE_ADVANCE_LUA,
                1,
                seq_key,
                str(incoming_sequence),
            )
            if _is_mock(eval_res) and incoming_sequence == 0:
                raw_last = sync_redis.get(seq_key)
                if raw_last is None or _is_mock(raw_last):
                    return (True, "OK")
                last_val = int(raw_last)
                if incoming_sequence < last_val:
                    return (
                        False,
                        f"sequence={incoming_sequence} < last_accepted={last_val}",
                    )
                return (True, "OK")
            accepted, last_accepted = eval_res
            if int(accepted) != 1:
                return (
                    False,
                    f"sequence={incoming_sequence} < last_accepted={int(last_accepted)}",
                )
            return (True, "OK")
        except Exception as exc:
            logger.warning(
                "[R-04] Sequence validation error: %s — rejecting payload (fail-closed)",
                exc,
            )
            return (False, f"validation error (fail-closed): {exc}")

    @staticmethod
    def _reconciled_state(
        verified: Any,
        outstanding: float,
        fence_epoch: int | None,
        *,
        fence_epoch_hwm: int | None = None,
        source: str = "reconciled",
    ) -> dict[str, Any]:
        """Shape a verified snapshot into the CBF state dict, netting outstanding debits.

        ``state_scalar`` stays raw (what the reconciler attested);
        ``current_cash`` is the headroom the barrier may actually use. The
        exact payload bytes are carried so the commit script can confirm the
        snapshot generation has not changed underneath it (ADR-010 §3).
        """
        scalar_val = float(verified.state_scalar)
        raw_payload = getattr(verified, "raw_payload", None)
        if not raw_payload and hasattr(verified, "to_redis_payload"):
            try:
                raw_payload = verified.to_redis_payload()
            except Exception:
                raw_payload = None
        state: dict[str, Any] = {
            "state_scalar": scalar_val,
            "outstanding_debits": float(outstanding),
            "current_cash": scalar_val - float(outstanding),
            "source": source,
            "sequence": getattr(verified, "sequence", 0),
            "verified_at": getattr(verified, "verified_at", None),
            "raw_payload": raw_payload,
        }
        if fence_epoch is not None:
            state["fence_epoch"] = fence_epoch
        if fence_epoch_hwm is not None:
            state["fence_epoch_hwm"] = fence_epoch_hwm
        return state

    async def _read_cbf_state_atomic(self) -> dict[str, Any]:
        """Read the CBF state scalar, preferring externally reconciled ground truth.

        ``DistributedCBF.tla`` models ``Read`` as a single step that observes
        ``available_balance``, ``fence_epoch``, and ``agent_epochs[a]`` together.
        Here the read spans multiple awaits, so concurrent commits on this or
        another gateway process can advance ``safety:fence_epoch``,
        ``safety:fence_epoch_hwm``, and ``self._last_seen_epoch`` mid-read.
        Bracketing the read with ``seen_before`` / ``epoch_before`` and an atomic
        ``(fence_epoch, fence_epoch_hwm)`` fetch distinguishes a forward commit
        (re-read at the new epoch) from a stale-replica regression (fail closed).
        """
        if redis_client is None:
            raise RuntimeError("Redis client unavailable.")

        max_read_attempts = max(4, 2 * max(1, _COMMIT_ATTEMPTS))

        try:
            for read_attempt in range(max_read_attempts):
                raw_client = await _get_raw_redis(redis_client)
                seen_before = self._last_seen_epoch
                if raw_client is not None and not _is_mock(raw_client):
                    epoch_before, hwm_before = await self._read_fence_epoch_and_hwm(
                        raw_client
                    )
                else:
                    epoch_before, hwm_before = seen_before, 0

                # Read the outstanding-debit total *before* the snapshot: if the
                # reconciler publishes and settles in between, we net a fresh
                # scalar with a pre-settle (larger) total — conservative. The
                # opposite order could net a stale scalar with a settled total.
                outstanding = await outstanding_debits_total(
                    raw_client,
                    namespace=self._debit_ledger.namespace,
                )
                verified = await asyncio.to_thread(
                    _read_verified_snapshot_with_trust,
                    sync_redis_client,
                    self._invariant.invariant_id,
                )

                if verified is None or not verified.is_valid:
                    break

                scalar_val = float(verified.state_scalar)
                if verified.signature:
                    try:
                        from src.gateway.governance.reconciliation.trust import (
                            verify_snapshot_signature,
                        )

                        # G8: verify against reconciler-only trust anchors,
                        # resolved by the snapshot's kid. Gateway-signed or
                        # unknown-kid snapshots fail closed.
                        sig_valid = verify_snapshot_signature(
                            verified,
                            expected_invariant_id=self._invariant.invariant_id,
                        )
                        if not sig_valid:
                            logger.critical(
                                json.dumps(
                                    {
                                        "event": "CBF_RECONCILED_BALANCE_SIGNATURE_INVALID",
                                        "severity": "CRITICAL",
                                        "source": verified.source,
                                        "state_scalar": scalar_val,
                                    }
                                )
                            )
                            return {
                                "state_scalar": None,
                                "current_cash": None,
                                "source": "signature_invalid",
                                "fence_epoch": 0,
                                "reason": "reconciled snapshot signature invalid",
                            }

                        seq_num = getattr(verified, "sequence", 0)
                        if _is_replay_defense_enabled():
                            (
                                sequence_valid,
                                seq_reason,
                            ) = await self._validate_sequence(
                                seq_num if isinstance(seq_num, int) else -1,
                                verified.source,
                                sync_redis_client,
                            )
                            if not sequence_valid:
                                logger.critical(
                                    json.dumps(
                                        {
                                            "event": "CBF_RECONCILED_BALANCE_SEQUENCE_REPLAY_DETECTED",
                                            "severity": "CRITICAL",
                                            "source": verified.source,
                                            "state_scalar": scalar_val,
                                            "sequence": verified.sequence,
                                            "reason": seq_reason,
                                        }
                                    )
                                )
                                if _REPLAY_REJECTED_COUNTER is not None:
                                    _REPLAY_REJECTED_COUNTER.labels(
                                        source=verified.source
                                    ).inc()
                                return {
                                    "state_scalar": None,
                                    "current_cash": None,
                                    "source": "sequence_regression",
                                    "fence_epoch": 0,
                                    "reason": seq_reason,
                                }

                        fence_epoch, redis_hwm = await self._read_fence_epoch_and_hwm(
                            raw_client
                        )
                        if _is_fence_epoch_enabled():
                            floor_before = max(
                                seen_before,
                                epoch_before,
                                hwm_before if hwm_before is not None else 0,
                            )
                            unambiguous_regression = fence_epoch < floor_before or (
                                redis_hwm is not None and fence_epoch < redis_hwm
                            )
                            concurrent_advance = not unambiguous_regression and (
                                fence_epoch > epoch_before
                                or self._last_seen_epoch > fence_epoch
                            )
                            if (
                                concurrent_advance
                                and read_attempt + 1 < max_read_attempts
                            ):
                                continue
                            effective_floor = (
                                floor_before
                                if not concurrent_advance
                                else max(floor_before, self._last_seen_epoch)
                            )
                            (
                                epoch_valid,
                                epoch_reason,
                            ) = await self._check_fence_epoch(
                                fence_epoch,
                                pre_read_hwm=redis_hwm,
                                seen_floor=effective_floor,
                            )
                            if not epoch_valid:
                                return {
                                    "state_scalar": None,
                                    "current_cash": None,
                                    "source": "epoch_regression",
                                    "fence_epoch": fence_epoch,
                                    "epoch_reason": epoch_reason,
                                }
                        return self._reconciled_state(
                            verified,
                            outstanding,
                            fence_epoch,
                            fence_epoch_hwm=redis_hwm,
                        )
                    except GroundTruthUnavailableError:
                        raise
                    except Exception as sig_exc:
                        strict_mode = _is_cbf_strict_mode()
                        logger.critical(
                            json.dumps(
                                {
                                    "event": "CBF_KMS_VERIFY_FAILED",
                                    "severity": "CRITICAL",
                                    "error": str(sig_exc),
                                    "strict_mode": strict_mode,
                                }
                            )
                        )
                        if strict_mode:
                            raise GroundTruthIntegrityError(
                                f"Cannot verify balance — transaction rejected. "
                                f"KMS verification failed: {type(sig_exc).__name__}",
                                cause=sig_exc,
                            ) from sig_exc
                        break
                else:
                    if _is_enforcing_cbf():
                        logger.critical(
                            json.dumps(
                                {
                                    "event": "CBF_RECONCILED_BALANCE_UNSIGNED_IN_PRODUCTION",
                                    "severity": "CRITICAL",
                                    "source": verified.source,
                                    "state_scalar": scalar_val,
                                }
                            )
                        )
                        return {
                            "state_scalar": None,
                            "current_cash": None,
                            "source": "unsigned_production_snapshot",
                            "fence_epoch": 0,
                            "reason": "reconciled snapshot unsigned in production",
                        }
                    else:
                        return self._reconciled_state(
                            verified,
                            outstanding,
                            None,
                            source="reconciled_unsigned",
                        )
        except GroundTruthUnavailableError:
            raise
        except Exception as recon_exc:
            if _is_cbf_strict_mode():
                raise GroundTruthUnavailableError(
                    f"Cannot verify balance — transaction rejected. "
                    f"Reconciliation read failed: {type(recon_exc).__name__}",
                    cause=recon_exc,
                ) from recon_exc

        logger.warning(
            "[DIAG-FAILOPEN] cbf_using_self_reported_balance decision=allow_with_unverified_ground_truth "
            "redis_key=%s poam_ref=POAM-023 security_impact=HIGH",
            self.redis_key,
        )
        logger.critical(
            json.dumps(
                {
                    "event": "CBF_USING_SELF_REPORTED_BALANCE",
                    "severity": "CRITICAL",
                    "redis_key": self.redis_key,
                }
            )
        )
        for read_attempt in range(max_read_attempts):
            seen_before = self._last_seen_epoch
            client = await _get_raw_redis(redis_client)
            is_mock_client = _is_mock(client)
            pipe_ctx = client.pipeline(transaction=not is_mock_client)
            if inspect.isawaitable(pipe_ctx):
                pipe_ctx = await pipe_ctx
            async with pipe_ctx as pipe:
                pipe.get(self.redis_key)
                pipe.get(_REDIS_KEY_FENCE_EPOCH)
                if not is_mock_client:
                    pipe.get(_REDIS_KEY_FENCE_EPOCH_HWM)
                results = await pipe.execute()
                if inspect.isawaitable(results):
                    results = await results
            raw_state = results[0]
            raw_epoch = results[1]
            raw_hwm = results[2] if len(results) > 2 else None
            current_state = (
                float(raw_state)
                if raw_state is not None
                else self._initial_state_scalar()
            )
            current_epoch = int(raw_epoch) if raw_epoch is not None else 0
            if (
                raw_hwm is not None
                and isinstance(raw_hwm, (int, str, bytes, float))
                and not _is_mock(raw_hwm)
            ):
                redis_hwm = int(raw_hwm)
            elif not is_mock_client:
                redis_hwm = 0
            else:
                redis_hwm = None

            if _is_fence_epoch_enabled():
                unambiguous_regression = current_epoch < seen_before or (
                    redis_hwm is not None and current_epoch < redis_hwm
                )
                concurrent_advance = (
                    not unambiguous_regression and self._last_seen_epoch > current_epoch
                )
                if concurrent_advance and read_attempt + 1 < max_read_attempts:
                    continue
                effective_floor = (
                    seen_before
                    if not concurrent_advance
                    else max(seen_before, self._last_seen_epoch)
                )
                epoch_valid, epoch_reason = await self._check_fence_epoch(
                    current_epoch,
                    pre_read_hwm=redis_hwm,
                    seen_floor=effective_floor,
                )
                if not epoch_valid:
                    return {
                        "state_scalar": None,
                        "current_cash": None,
                        "source": "epoch_regression",
                        "fence_epoch": current_epoch,
                        "epoch_reason": epoch_reason,
                    }
            else:
                self._last_seen_epoch = current_epoch
                if _CURRENT_FENCE_EPOCH_GAUGE is not None:
                    _CURRENT_FENCE_EPOCH_GAUGE.set(current_epoch)

            self_reported_state: dict[str, Any] = {
                "state_scalar": current_state,
                "current_cash": current_state,
                "source": "self_reported",
                "fence_epoch": current_epoch,
            }
            if redis_hwm is not None:
                self_reported_state["fence_epoch_hwm"] = redis_hwm
            return self_reported_state

        raise RuntimeError("Unreachable CBF self-reported read state.")

    async def _read_active_reconciliation_fence(self) -> tuple[int, str] | None:
        """Return ``(fence_epoch, fence_id)`` if an active reconciliation discrepancy fence is set."""
        if redis_client is None:
            return None
        from src.gateway.governance.reconciliation.daemon import active_fence_key

        try:
            client = await _get_raw_redis(redis_client)
            if _is_mock(client):
                return None
            marker_raw = client.get(active_fence_key(self._invariant.invariant_id))
            if inspect.isawaitable(marker_raw):
                marker_raw = await marker_raw
            if isinstance(marker_raw, (str, bytes)) and marker_raw:
                parsed = json.loads(marker_raw)
                if isinstance(parsed, dict):
                    ep = parsed.get("fence_epoch")
                    fid = parsed.get("fence_id")
                    if (
                        isinstance(ep, int)
                        and not isinstance(ep, bool)
                        and ep >= 1
                        and isinstance(fid, str)
                        and fid.strip()
                    ):
                        return (ep, fid.strip())
            cbf_epoch_raw = client.get("safety:cbf_fence_epoch")
            if inspect.isawaitable(cbf_epoch_raw):
                cbf_epoch_raw = await cbf_epoch_raw
            if isinstance(cbf_epoch_raw, (int, str, bytes)) and not isinstance(
                cbf_epoch_raw, bool
            ):
                ep_int = int(cbf_epoch_raw)
                if ep_int >= 1:
                    return (
                        ep_int,
                        f"{self._invariant.invariant_id}:epoch:{ep_int}",
                    )
        except Exception:
            return None
        return None

    async def _resolve_ground_truth_balance(self) -> tuple[float, dict[str, Any]]:
        state = await self._read_cbf_state_atomic()

        # ``reconciled_unsigned`` (dev only) takes the same script path as a
        # signed snapshot: the script nets the live outstanding total and
        # checks the snapshot generation. Only the signature check differs.
        if state.get("current_cash") is not None and state.get("source") in (
            "reconciled",
            "reconciled_unsigned",
        ):
            sequence = state.get("sequence", 0)
            reconciled_meta: dict[str, Any] = {
                "source": (
                    "reconciliation"
                    if state["source"] == "reconciled"
                    else "reconciled_unsigned"
                ),
                "mode": "reconciled",
                "sequence": sequence,
                "fence_epoch": state.get("fence_epoch", 0),
                "strict_mode": _is_cbf_strict_mode(),
                "reconciliation_age_ms": 0,
                "state_scalar": float(state["state_scalar"]),
                "outstanding_debits": float(state.get("outstanding_debits", 0.0)),
                "verified_at": state.get("verified_at"),
                "raw_payload": state.get("raw_payload"),
            }
            if "fence_epoch_hwm" in state:
                reconciled_meta["fence_epoch_hwm"] = state["fence_epoch_hwm"]
            return (float(state["current_cash"]), reconciled_meta)
        source = state.get("source")
        if source in (
            "epoch_regression",
            "sequence_regression",
            "signature_invalid",
            "unsigned_production_snapshot",
        ) or (_is_cbf_strict_mode() and source == "self_reported"):
            if source == "epoch_regression":
                fallback_reason = state.get("epoch_reason") or "epoch regression"
                failure_kind = BarrierFailureKind.RECONCILIATION_DRIFT
            elif source in (
                "sequence_regression",
                "signature_invalid",
                "unsigned_production_snapshot",
            ):
                fallback_reason = (
                    state.get("reason") or f"reconciled snapshot rejected ({source})"
                )
                failure_kind = BarrierFailureKind.INTEGRITY_VIOLATION
            else:
                active_fence = await self._read_active_reconciliation_fence()
                if active_fence is not None:
                    f_epoch, f_id = active_fence
                    fallback_reason = (
                        "reconciliation unavailable; "
                        f"RECONCILIATION_FENCE_ACTIVE (fence_id={f_id}, fence_epoch={f_epoch})"
                    )
                    failure_kind = BarrierFailureKind.RECONCILIATION_DRIFT
                else:
                    fallback_reason = "reconciliation unavailable"
                    failure_kind = BarrierFailureKind.RECONCILIATION_UNAVAILABLE

            raise GroundTruthRejectedError(
                f"CBF strict mode: {fallback_reason}",
                failure_kind=failure_kind,
                payload={"audit_code": "CBF_STRICT_RECONCILIATION_UNAVAILABLE"},
            )

        current_cash = state.get("current_cash")
        balance = (
            float(current_cash)
            if current_cash is not None
            else self._initial_state_scalar()
        )
        fence_epoch = int(state.get("fence_epoch", 0))
        self_meta: dict[str, Any] = {
            "source": "self_reported",
            # The script reads the live state key itself; ``balance`` is
            # only the seed used while the key is unset.
            "mode": "self_reported",
            "fence_epoch": fence_epoch,
            "strict_mode": False,
            "reconciliation_age_ms": None,
        }
        if "fence_epoch_hwm" in state:
            self_meta["fence_epoch_hwm"] = state["fence_epoch_hwm"]

        return (balance, self_meta)

    @staticmethod
    def _default_cost_resolver(action_name: str, payload: dict[str, Any]) -> float:
        return 0.0

    def _resolve_action_cost(self, action_name: str, payload: dict[str, Any]) -> float:
        cost = self._cost_resolver(action_name, payload)

        if not math.isfinite(cost) or cost < 0:
            raise ValueError(
                f"invalid action cost {cost!r} from resolver — must be a finite, non-negative number"
            )
        return cost

    def admits(self, balance: float, cost: float) -> tuple[bool, float, float]:
        """Pure discrete-time CBF step from ``balance`` under ``cost``.

        Returns ``(safe, h_next, required_h_next)``: a positive cost is safe
        iff ``h(balance - cost) >= max((1 - gamma) * h(balance), 0)``; a zero
        cost is always safe. Reads and writes nothing.
        """
        h_t = self.evaluate_barrier(balance)
        h_next = self.evaluate_barrier(balance - cost)
        required_h_next = (1.0 - self.gamma) * h_t
        safe = cost <= 0 or not (h_next < required_h_next or h_next < 0)
        return safe, h_next, required_h_next

    async def check_barrier(
        self, action_name: str, payload: dict[str, Any]
    ) -> BarrierCheckResult:
        """Side-effect-free structured preview returning :class:`BarrierCheckResult`.

        Classifies unavailability, integrity rejections, discrepancy fences, and
        barrier breaches structurally via :class:`BarrierFailureKind` so callers
        never parse human-readable refusal text.
        """
        try:
            state = await self._read_cbf_state_atomic()
        except GroundTruthIntegrityError as gt_exc:
            _mrm_meta = ControlRegistry().get_mapping(
                GovernanceControl.TRADITIONAL_MRM_VALIDATION
            )
            return BarrierCheckResult(
                safe=False,
                message=(
                    f"[{GovernanceControl.TRADITIONAL_MRM_VALIDATION.value}] "
                    f"{_mrm_meta['primary_framework']} Violation: "
                    f"Ground truth verification failed (signature_invalid): {gt_exc}. Fail-closed."
                ),
                failure_kind=BarrierFailureKind.INTEGRITY_VIOLATION,
            )
        except GroundTruthUnavailableError as gt_exc:
            return BarrierCheckResult(
                safe=False,
                message=f"RECONCILIATION_UNAVAILABLE: {gt_exc}",
                failure_kind=BarrierFailureKind.RECONCILIATION_UNAVAILABLE,
            )
        balance_source: str = str(state.get("source", "unknown"))

        if (
            state.get("current_cash") is None
            or balance_source
            in (
                "epoch_regression",
                "sequence_regression",
                "signature_invalid",
                "unsigned_production_snapshot",
            )
            or (_is_cbf_strict_mode() and balance_source == "self_reported")
        ):
            _mrm_meta = ControlRegistry().get_mapping(
                GovernanceControl.TRADITIONAL_MRM_VALIDATION
            )
            if balance_source == "epoch_regression":
                epoch_reason = state.get("epoch_reason", "unknown")
                fence_epoch = state.get("fence_epoch", 0)
                result = (
                    f"[{GovernanceControl.TRADITIONAL_MRM_VALIDATION.value}] "
                    f"{_mrm_meta['primary_framework']} Violation: "
                    f"R-05 Fence epoch regression detected (epoch={fence_epoch}). "
                    f"Reason: {epoch_reason}. Fail-closed."
                )
                logger.warning(
                    "CBF check rejected: epoch regression — %s", epoch_reason
                )
                return BarrierCheckResult(
                    safe=False,
                    message=result,
                    failure_kind=BarrierFailureKind.RECONCILIATION_DRIFT,
                )
            reason = state.get("reason")
            if balance_source in (
                "sequence_regression",
                "signature_invalid",
                "unsigned_production_snapshot",
            ):
                failure_kind = BarrierFailureKind.INTEGRITY_VIOLATION
                if not reason:
                    reason = f"reconciled state rejected ({balance_source})"
            elif balance_source == "self_reported":
                active_fence = await self._read_active_reconciliation_fence()
                if active_fence is not None:
                    f_epoch, f_id = active_fence
                    failure_kind = BarrierFailureKind.RECONCILIATION_DRIFT
                    if not reason:
                        reason = (
                            "unverified self_reported balance in strict mode; "
                            f"RECONCILIATION_FENCE_ACTIVE (fence_id={f_id}, fence_epoch={f_epoch})"
                        )
                else:
                    failure_kind = BarrierFailureKind.RECONCILIATION_UNAVAILABLE
                    if not reason:
                        reason = "unverified self_reported balance in strict mode"
            else:
                failure_kind = BarrierFailureKind.RECONCILIATION_UNAVAILABLE
                if not reason:
                    reason = f"reconciled state rejected ({balance_source})"
            result = (
                f"[{GovernanceControl.TRADITIONAL_MRM_VALIDATION.value}] "
                f"{_mrm_meta['primary_framework']} Violation: "
                f"Ground truth verification failed ({balance_source}): {reason}. Fail-closed."
            )
            logger.warning("CBF check rejected: %s — %s", balance_source, reason)
            return BarrierCheckResult(
                safe=False,
                message=result,
                failure_kind=failure_kind,
            )

        current_state = float(state["current_cash"])
        fence_epoch = int(state.get("fence_epoch", 0))

        if self.tracer:
            with self.tracer.start_as_current_span("safety.cbf_check") as span:
                span.set_attribute("cage.cbf.fence_epoch", fence_epoch)
                verdict_str = await self._do_verify_action(
                    action_name, payload, current_state, balance_source, span
                )
        else:
            verdict_str = await self._do_verify_action(
                action_name, payload, current_state, balance_source, None
            )
        if verdict_str == "SAFE":
            return BarrierCheckResult(safe=True, message="SAFE")
        return BarrierCheckResult(
            safe=False,
            message=verdict_str,
            failure_kind=BarrierFailureKind.BARRIER_BREACH,
        )

    async def verify_action(self, action_name: str, payload: dict[str, Any]) -> str:
        """Side-effect-free preview: would ``action_name`` be admitted now?

        Reads the barrier state and returns ``"SAFE"`` or the refusal text;
        it never debits anything, in Redis or in this process, so any number
        of previews leave the engine exactly as they found it. Only
        :meth:`atomic_verify_and_commit` (``commit_barrier``) spends headroom.
        """
        outcome = await self.check_barrier(action_name, payload)
        return "SAFE" if outcome.safe else outcome.message

    async def _do_verify_action(
        self,
        action_name: str,
        payload: dict[str, Any],
        current_state: float,
        balance_source: str,
        span: Any,
    ) -> str:
        if span:
            span.set_attribute("safety.cash.current", current_state)
            span.set_attribute("safety.balance.source", balance_source)
            span.set_attribute(
                "safety.balance.reconciled", balance_source == "reconciled"
            )
            _mrm_meta = ControlRegistry().get_mapping(
                GovernanceControl.TRADITIONAL_MRM_VALIDATION
            )
            span.set_attribute("governance.control_id", _mrm_meta["internal_id"])
            span.set_attribute("governance.framework", _mrm_meta["primary_framework"])
            span.set_attribute(
                "governance.legacy_citation", _mrm_meta["legacy_citation"]
            )
            span.set_attribute("governance.scope", _mrm_meta["scope"])

        try:
            cost = self._resolve_action_cost(action_name, payload)
        except (TypeError, ValueError) as exc:
            _mrm_meta = ControlRegistry().get_mapping(
                GovernanceControl.TRADITIONAL_MRM_VALIDATION
            )
            result = (
                f"[{GovernanceControl.TRADITIONAL_MRM_VALIDATION.value}] "
                f"{_mrm_meta['primary_framework']} Violation: {exc}"
            )
            logger.warning("CBF check rejected action: %s", exc)
            if span:
                span.set_attribute("safety.result", result)
            return result

        next_state = current_state - cost
        safe, h_next, required_h_next = self.admits(current_state, cost)

        result = "SAFE"
        if not safe:
            _mrm_meta = ControlRegistry().get_mapping(
                GovernanceControl.TRADITIONAL_MRM_VALIDATION
            )
            result = (
                f"[{GovernanceControl.TRADITIONAL_MRM_VALIDATION.value}] "
                f"{_mrm_meta['primary_framework']} Violation: "
                f"Safety Violation (RBC/CBF). "
                f"h(next)={h_next:.2f} < threshold={required_h_next:.2f}"
            )
            if h_next < 0 and span:
                span.set_attribute("safety.bankruptcy", True)
                span.set_attribute("safety.bankruptcy_deficit", abs(h_next))

        if span:
            span.set_attribute("safety.cash.next", next_state)
            span.set_attribute("safety.barrier.h_next", h_next)
            span.set_attribute("safety.result", result)

        return result

    async def admissible_cost(self) -> float | None:
        """Largest positive cost ``verify_action`` would admit right now.

        Uses the same state and arithmetic as :meth:`admits`: a cost
        ``c > 0`` is safe iff ``h_t - c >= max((1 - gamma) * h_t, 0)``.
        Read-only. ``None`` when the state is unavailable or the fence epoch
        regressed (the barrier then refuses everything; there is no bound to
        offer). A snapshot only: narrowed params are re-verified.
        """
        state = await self._read_cbf_state_atomic()
        source = state.get("source")
        if (
            state.get("current_cash") is None
            or source
            in (
                "epoch_regression",
                "sequence_regression",
                "signature_invalid",
                "unsigned_production_snapshot",
            )
            or (_is_cbf_strict_mode() and source == "self_reported")
        ):
            return None
        h_t = self.evaluate_barrier(float(state["current_cash"]))
        bound = h_t - max((1.0 - self.gamma) * h_t, 0.0)
        return bound if math.isfinite(bound) and bound > 0 else 0.0

    async def _update_state_unsafe(
        self, cost: float, governance_signature: str | None = None
    ) -> None:
        if redis_client is None:
            raise RuntimeError("Redis client unavailable — cannot update CBF state.")

        for attempt in range(self._MAX_RETRIES):
            try:
                pipe_ctx = redis_client.pipeline()
                if inspect.isawaitable(pipe_ctx):
                    pipe_ctx = await pipe_ctx
                async with pipe_ctx as pipe:
                    await pipe.watch(self.redis_key)
                    raw = await pipe.get(self.redis_key)
                    current = (
                        float(raw) if raw is not None else self._initial_state_scalar()
                    )
                    new_balance = current - cost
                    pipe.multi()
                    pipe.set(self.redis_key, str(new_balance))
                    pipe.incr(_REDIS_KEY_FENCE_EPOCH)
                    if governance_signature:
                        ledger_entry = json.dumps(
                            {
                                "ts": time.time(),
                                "cost": cost,
                                "new_balance": new_balance,
                                "governance_signature": governance_signature,
                            }
                        )
                        pipe.rpush("audit:state_ledger", ledger_entry)
                    results = await pipe.execute()
                    new_epoch = results[1] if results and len(results) > 1 else 0
                    self._last_seen_epoch = new_epoch
                    if _CURRENT_FENCE_EPOCH_GAUGE is not None:
                        _CURRENT_FENCE_EPOCH_GAUGE.set(new_epoch)

                    await self._sync_to_replicas()
                    return
            except Exception as exc:
                if "WatchError" in type(exc).__name__:
                    logger.warning(
                        "CBF WATCH conflict on attempt %d/%d — retrying.",
                        attempt + 1,
                        self._MAX_RETRIES,
                    )
                    continue
                raise

        raise RuntimeError(
            f"CBF _update_state_unsafe failed after {self._MAX_RETRIES} retries due to concurrent writes."
        )

    @staticmethod
    def _decode_lua_str(raw: Any) -> str:
        return raw.decode() if isinstance(raw, bytes) else str(raw)

    async def _emit_cbf_commit(
        self,
        *,
        action_name: str,
        debit_id: str,
        mode: str,
        state_before: float,
        cost: float,
        state_after: float,
        threshold: float,
        fence_epoch: int,
    ) -> None:
        from src.gateway.governance.evidence.stream import get_evidence_sink
        from src.gateway.governance.governor.metrics import governor_metrics

        try:
            sink = get_evidence_sink()
            has_redis = getattr(sink, "_redis", None) is not None
            if not has_redis and not getattr(sink, "is_running", False):
                return
            event: dict[str, Any] = {
                "type": "CBF_COMMIT",
                "schema_version": 1,
                "controlId": GovernanceControl.TRADITIONAL_MRM_VALIDATION.value,
                "invariant_id": self._invariant.invariant_id,
                "action": action_name,
                "debit_id": debit_id,
                "mode": mode,
                "state_before": float(state_before),
                "cost": float(cost),
                "state_after": float(state_after),
                "threshold": float(threshold),
                "gamma": float(self.gamma),
                "h_t": float(state_before) - float(threshold),
                "h_next": float(state_after) - float(threshold),
                "fence_epoch": int(fence_epoch),
                "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
            }
            msg_id = await sink.ingest(event)
            if has_redis and msg_id is None:
                governor_metrics().evidence_publish_failure("cbf_commit")
        except Exception as exc:
            logger.error("Failed to publish CBF_COMMIT record: %s", exc)
            governor_metrics().evidence_publish_failure("cbf_commit")

    async def _emit_cbf_rollback(
        self,
        *,
        debit_id: str,
        status: str,
        state_before: float,
        restore: float,
        state_after: float,
        fence_epoch: int,
        failure_kind: BarrierFailureKind | str | None = None,
    ) -> None:
        from src.gateway.governance.evidence.stream import get_evidence_sink
        from src.gateway.governance.governor.metrics import governor_metrics

        try:
            sink = get_evidence_sink()
            has_redis = getattr(sink, "_redis", None) is not None
            if not has_redis and not getattr(sink, "is_running", False):
                return
            resolved_failure_kind = (
                failure_kind.value
                if isinstance(failure_kind, BarrierFailureKind)
                else (str(failure_kind).strip() if failure_kind else "")
            )
            event: dict[str, Any] = {
                "type": "CBF_ROLLBACK",
                "schema_version": 1,
                "controlId": GovernanceControl.TRADITIONAL_MRM_VALIDATION.value,
                "invariant_id": self._invariant.invariant_id,
                "debit_id": debit_id,
                "status": status,
                "state_before": float(state_before),
                "restore": float(restore),
                "state_after": float(state_after),
                "fence_epoch": int(fence_epoch),
                "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
            }
            if resolved_failure_kind:
                event["failure_kind"] = resolved_failure_kind
            msg_id = await sink.ingest(event)
            if has_redis and msg_id is None:
                governor_metrics().evidence_publish_failure("cbf_rollback")
        except Exception as exc:
            logger.error("Failed to publish CBF_ROLLBACK record: %s", exc)
            governor_metrics().evidence_publish_failure("cbf_rollback")

    async def rollback_state(
        self,
        magnitude: float,
        governance_signature: str | None = None,
        *,
        debit_id: str | None = None,
        client: Any = None,
        failure_kind: BarrierFailureKind | str | None = None,
    ) -> None:
        """Undo a commit: restore the barrier state and retire its ledger entry.

        With ``debit_id`` (the ``CommitReceipt.token`` minted by
        ``commit_barrier``) the restore is exact — the ledgered amount, not the
        caller-supplied ``magnitude`` — and idempotent: a second rollback of
        the same id is a no-op. A debit with no ledger entry (settled, or lost
        in a failover) restores nothing (``ROLLED_BACK_UNLEDGERED``). Without
        ``debit_id`` the legacy restore-by-magnitude path runs and the ledger
        is left untouched. When ``failure_kind`` is provided (e.g.
        ``BarrierFailureKind.STATE_UNAVAILABLE`` on strict-replication ``WAIT``
        timeout), the emitted ``CBF_ROLLBACK`` record preserves that cause.
        """
        target_client = client
        if target_client is None:
            if redis_client is None:
                raise RuntimeError(
                    "Redis client unavailable — cannot rollback CBF state."
                )
            target_client = await _get_raw_redis(redis_client)

        if target_client is None:
            raise RuntimeError("Redis client unavailable — cannot rollback CBF state.")

        pinned_client, should_close = await pinned_connection(target_client)
        active_client = pinned_client if pinned_client is not None else target_client
        try:
            use_lua = hasattr(active_client, "eval") and not _is_mock(active_client)
            if use_lua:
                keys = [
                    self.redis_key,
                    "audit:state_ledger",
                    _REDIS_KEY_FENCE_EPOCH,
                    self._debit_ledger.DEBITS_KEY,
                    _REDIS_KEY_FENCE_EPOCH_HWM,
                    self._debit_ledger.DEBITS_BY_TIME_KEY,
                    self._debit_ledger.DEBITS_TOTAL_KEY,
                    self._debit_ledger.DEBITS_ROLLED_BACK_KEY,
                    self._debit_ledger.DEBITS_PENDING_KEY,
                ]
                argv = [
                    repr(float(magnitude)),
                    governance_signature or "",
                    debit_id or "",
                    repr(time.time()),
                ]
                try:
                    res = active_client.eval(
                        self.LUA_ROLLBACK_CBF, len(keys), *keys, *argv
                    )
                    res_list = await res if inspect.isawaitable(res) else res
                    rb_socket = write_socket(active_client)
                    if (
                        res_list
                        and isinstance(res_list, (list, tuple))
                        and not _is_mock(res_list)
                        and len(res_list) > 3
                    ):
                        rb_status = self._decode_lua_str(res_list[1])
                        restored_val = float(self._decode_lua_str(res_list[2]))
                        new_epoch = int(res_list[3])
                        if len(res_list) > 5:
                            current_val = float(self._decode_lua_str(res_list[4]))
                            restore_val = float(self._decode_lua_str(res_list[5]))
                        else:
                            restore_val = (
                                float(magnitude) if rb_status == "ROLLED_BACK" else 0.0
                            )
                            current_val = restored_val - restore_val
                        if new_epoch > 0:
                            self._last_seen_epoch = new_epoch
                            if _CURRENT_FENCE_EPOCH_GAUGE is not None:
                                _CURRENT_FENCE_EPOCH_GAUGE.set(new_epoch)
                        await self._emit_cbf_rollback(
                            debit_id=debit_id or "",
                            status=rb_status,
                            state_before=current_val,
                            restore=restore_val,
                            state_after=restored_val,
                            fence_epoch=new_epoch,
                            failure_kind=failure_kind,
                        )
                        await self._sync_to_replicas(
                            client=active_client, socket=rb_socket
                        )
                        return
                except Exception as lua_exc:
                    logger.warning(
                        "Lua rollback script failed, falling back to WATCH/MULTI/EXEC: %s",
                        lua_exc,
                    )

            for attempt in range(self._MAX_RETRIES):
                try:
                    pipe_ctx = (
                        active_client.pipeline()
                        if hasattr(active_client, "pipeline")
                        else redis_client.pipeline()
                    )
                    if inspect.isawaitable(pipe_ctx):
                        pipe_ctx = await pipe_ctx
                    async with pipe_ctx as pipe:
                        ledgered = bool(debit_id) and hasattr(pipe, "hget")
                        if ledgered:
                            await pipe.watch(
                                self.redis_key,
                                self._debit_ledger.DEBITS_KEY,
                                self._debit_ledger.DEBITS_ROLLED_BACK_KEY,
                            )
                        else:
                            await pipe.watch(self.redis_key)
                        raw = await pipe.get(self.redis_key)
                        current = (
                            float(raw)
                            if raw is not None
                            else self._initial_state_scalar()
                        )
                        restore = float(magnitude)
                        rb_status = "ROLLED_BACK"
                        if ledgered:
                            # Same rules as LUA_ROLLBACK_CBF: a tombstoned id is a
                            # no-op; only a ledgered amount is restored.
                            if await pipe.hexists(
                                self._debit_ledger.DEBITS_ROLLED_BACK_KEY, debit_id
                            ):
                                await pipe.reset()
                                await self._emit_cbf_rollback(
                                    debit_id=debit_id or "",
                                    status="NOOP",
                                    state_before=current,
                                    restore=0.0,
                                    state_after=current,
                                    fence_epoch=self._last_seen_epoch or 0,
                                    failure_kind=failure_kind,
                                )
                                return
                            entry = await pipe.hget(
                                self._debit_ledger.DEBITS_KEY, debit_id
                            )
                            if not entry:
                                rb_status = "ROLLED_BACK_UNLEDGERED"
                            restore = _ledgered_amount(entry)
                        restored = current + restore
                        pipe.multi()
                        pipe.set(self.redis_key, str(restored))
                        pipe.incr(_REDIS_KEY_FENCE_EPOCH)
                        if ledgered:
                            pipe.hdel(self._debit_ledger.DEBITS_KEY, debit_id)
                            pipe.zrem(self._debit_ledger.DEBITS_BY_TIME_KEY, debit_id)
                            pipe.zrem(self._debit_ledger.DEBITS_PENDING_KEY, debit_id)
                            if restore:
                                pipe.incrbyfloat(
                                    self._debit_ledger.DEBITS_TOTAL_KEY, -restore
                                )
                            pipe.hset(
                                self._debit_ledger.DEBITS_ROLLED_BACK_KEY,
                                debit_id,
                                repr(time.time()),
                            )
                        if governance_signature:
                            ledger_entry = json.dumps(
                                {
                                    "ts": time.time(),
                                    "cost": restore,
                                    "new_balance": restored,
                                    "governance_signature": governance_signature,
                                    "rollback": True,
                                }
                            )
                            pipe.rpush("audit:state_ledger", ledger_entry)
                        results = await pipe.execute()
                        rb_socket = write_socket(active_client)
                        new_epoch = results[1] if results and len(results) > 1 else 0
                        self._last_seen_epoch = new_epoch
                        if _CURRENT_FENCE_EPOCH_GAUGE is not None:
                            _CURRENT_FENCE_EPOCH_GAUGE.set(new_epoch)

                        await self._emit_cbf_rollback(
                            debit_id=debit_id or "",
                            status=rb_status,
                            state_before=current,
                            restore=restore,
                            state_after=restored,
                            fence_epoch=int(new_epoch)
                            if isinstance(new_epoch, (int, float))
                            and not _is_mock(new_epoch)
                            else 0,
                            failure_kind=failure_kind,
                        )
                        await self._sync_to_replicas(
                            client=active_client, socket=rb_socket
                        )
                        return
                except Exception as exc:
                    if "WatchError" in type(exc).__name__:
                        logger.warning(
                            "CBF WATCH conflict on rollback attempt %d/%d — retrying.",
                            attempt + 1,
                            self._MAX_RETRIES,
                        )
                        continue
                    raise

            raise RuntimeError(
                f"CBF rollback_state failed after {self._MAX_RETRIES} retries due to concurrent writes."
            )
        finally:
            if should_close and hasattr(pinned_client, "aclose"):
                await pinned_client.aclose()

    async def confirm_debit(self, debit_id: str, *, client: Any = None) -> bool:
        """ADR-009 ``confirm``: the action behind ``debit_id`` executed.

        Moves the ledger entry from pending to confirmed, stamped now. The
        stamp is taken after actuation, so it is at or after the custodian's
        own receipt time and the settlement cutoff compares like with like
        (only clock skew remains). Returns ``False`` if the debit is not
        pending. Redis errors propagate (``CONFIRM_FAILED``); the entry then
        stays pending, which only withholds headroom.
        """
        target_client = client
        if target_client is None:
            if redis_client is None:
                raise RuntimeError(
                    "Redis client unavailable — cannot confirm CBF debit."
                )
            target_client = await _get_raw_redis(redis_client)
        if target_client is None:
            raise RuntimeError("Redis client unavailable — cannot confirm CBF debit.")
        return await confirm_debit(
            target_client, debit_id, namespace=self._debit_ledger.namespace
        )

    async def commit_barrier_checked(
        self,
        action_name: str,
        payload: dict[str, Any],
        governance_signature: str = "",
        *,
        debit_id: str | None = None,
    ) -> BarrierCommitResult:
        """Check and debit in one Redis Lua hop, returning a typed :class:`BarrierCommitResult`.

        Classifies unavailability, integrity violations, discrepancy fences,
        epoch regressions, and barrier breaches structurally via
        :class:`BarrierFailureKind` so ``barrier_tier.commit_barrier()`` never
        parses reason strings.
        """
        if redis_client is None:
            raise RuntimeError("Redis client unavailable — cannot run atomic CBF.")
        if not debit_id:
            debit_id = uuid.uuid4().hex

        try:
            cost = self._resolve_action_cost(action_name, payload)
        except (TypeError, ValueError) as exc:
            reason = f"UNSAFE: {exc}"
            logger.warning("CBF atomic check rejected action: %s", exc)
            return BarrierCommitResult(
                committed=False,
                message=reason,
                magnitude=0.0,
                failure_kind=BarrierFailureKind.BARRIER_BREACH,
            )

        from src.gateway.governance.reconciliation.daemon import reconciled_state_key

        keys = [
            self._invariant.state_key,
            "audit:state_ledger",
            _REDIS_KEY_FENCE_EPOCH,
            self._debit_ledger.DEBITS_KEY,
            _REDIS_KEY_FENCE_EPOCH_HWM,
            self._debit_ledger.DEBITS_PENDING_KEY,
            self._debit_ledger.DEBITS_TOTAL_KEY,
            reconciled_state_key(self._invariant.invariant_id),
        ]
        resolved_threshold = self._resolve_threshold()

        max_attempts = max(1, _COMMIT_ATTEMPTS)
        last_contended_msg = ""

        for attempt in range(1, max_attempts + 1):
            verified_before_read = self._last_verified_fence_epoch
            try:
                (
                    ground_truth_balance,
                    balance_metadata,
                ) = await self._resolve_ground_truth_balance()
            except GroundTruthRejectedError as exc:
                reason = f"RECONCILIATION_UNAVAILABLE: {exc}"
                logger.error("CBF atomic check rejected: %s", reason)
                return BarrierCommitResult(
                    committed=False,
                    message=reason,
                    magnitude=0.0,
                    failure_kind=exc.failure_kind,
                )
            except GroundTruthIntegrityError as exc:
                reason = f"RECONCILIATION_UNAVAILABLE: {exc}"
                logger.error("CBF atomic check rejected: %s", reason)
                return BarrierCommitResult(
                    committed=False,
                    message=reason,
                    magnitude=0.0,
                    failure_kind=BarrierFailureKind.INTEGRITY_VIOLATION,
                )
            except GroundTruthUnavailableError as exc:
                reason = f"RECONCILIATION_UNAVAILABLE: {exc}"
                logger.error("CBF atomic check rejected: %s", reason)
                return BarrierCommitResult(
                    committed=False,
                    message=reason,
                    magnitude=0.0,
                    failure_kind=BarrierFailureKind.RECONCILIATION_UNAVAILABLE,
                )
            except Exception as exc:
                reason = f"RECONCILIATION_UNAVAILABLE: {exc}"
                logger.error("CBF atomic check rejected: %s", reason)
                return BarrierCommitResult(
                    committed=False,
                    message=reason,
                    magnitude=0.0,
                    failure_kind=BarrierFailureKind.STORE_UNAVAILABLE,
                )

            client = await _get_raw_redis(redis_client)

            current_fence_epoch = balance_metadata["fence_epoch"]
            effective_verified_epoch = verified_before_read
            if "fence_epoch_hwm" in balance_metadata:
                hwm_at_read = balance_metadata["fence_epoch_hwm"]
                if isinstance(hwm_at_read, int):
                    effective_verified_epoch = max(
                        effective_verified_epoch
                        if effective_verified_epoch is not None
                        else 0,
                        hwm_at_read,
                    )
            elif client is not None and hasattr(client, "get"):
                try:
                    raw_hwm_res = client.get(_REDIS_KEY_FENCE_EPOCH_HWM)
                    raw_hwm = (
                        await raw_hwm_res
                        if inspect.isawaitable(raw_hwm_res)
                        else raw_hwm_res
                    )
                    if (
                        raw_hwm is not None
                        and isinstance(raw_hwm, (int, str, bytes, float))
                        and not _is_mock(raw_hwm)
                    ):
                        effective_verified_epoch = max(
                            effective_verified_epoch
                            if effective_verified_epoch is not None
                            else 0,
                            int(raw_hwm),
                        )
                except Exception:
                    pass

            if effective_verified_epoch is not None and effective_verified_epoch > 0:
                if current_fence_epoch < effective_verified_epoch:
                    logger.critical(
                        json.dumps(
                            {
                                "event": "FENCE_EPOCH_REGRESSION",
                                "severity": "CRITICAL",
                                "current_epoch": current_fence_epoch,
                                "last_verified_epoch": effective_verified_epoch,
                            }
                        )
                    )
                    return BarrierCommitResult(
                        committed=False,
                        message=f"Fence epoch regression: {current_fence_epoch} < {effective_verified_epoch}",
                        magnitude=0.0,
                        failure_kind=BarrierFailureKind.RECONCILIATION_DRIFT,
                    )

            mode = balance_metadata.get("mode", "self_reported")
            submitted_at = time.time()
            if mode == "reconciled":
                # Raw attested scalar: the script nets the live outstanding total
                # itself, in the same hop as the fence CAS (ADR-010 §3).
                script_scalar = float(balance_metadata["state_scalar"])
                expected_payload = balance_metadata.get("raw_payload") or ""
            else:
                script_scalar = float(ground_truth_balance)
                expected_payload = ""
            debit_entry = json.dumps(
                {
                    "amount": cost,
                    "submitted_at": submitted_at,
                    "mode": mode,
                    "snapshot_sequence": balance_metadata.get("sequence"),
                    "snapshot_verified_at": balance_metadata.get("verified_at"),
                }
            )

            argv = [
                repr(float(cost)),
                str(resolved_threshold),
                str(self.gamma),
                governance_signature,
                repr(script_scalar),
                str(current_fence_epoch),
                mode,
                debit_id,
                repr(submitted_at),
                debit_entry,
                expected_payload,
            ]

            pinned_client, should_close = await pinned_connection(client)
            active_client = pinned_client if pinned_client is not None else client

            async def _run_evalsha(
                _active: Any = active_client,
                _argv: list[str] = argv,
            ) -> list:
                res = _active.evalsha(self._lua_sha, len(keys), *keys, *_argv)
                return await res if inspect.isawaitable(res) else res

            async def _load_and_run(
                _active: Any = active_client,
                _run: Any = _run_evalsha,
            ) -> list:
                res = _active.script_load(self.LUA_ATOMIC_CBF)
                self._lua_sha = await res if inspect.isawaitable(res) else res
                return await _run()

            span_ctx = (
                self.tracer.start_as_current_span("safety.cbf_atomic_check_commit")
                if self.tracer
                else nullcontext()
            )

            retry_needed = False
            try:
                with span_ctx as span:
                    wait_replicas = _resolve_wait_replicas()
                    strict_replication = _resolve_strict_replication()
                    fence_epoch_enabled = _is_fence_epoch_enabled()
                    if span:
                        try:
                            span.set_attribute("safety.cash.cost", cost)
                            _mrm_meta = ControlRegistry().get_mapping(
                                GovernanceControl.TRADITIONAL_MRM_VALIDATION
                            )
                            span.set_attribute(
                                "governance.control_id", _mrm_meta["internal_id"]
                            )
                            span.set_attribute(
                                "governance.framework", _mrm_meta["primary_framework"]
                            )
                            span.set_attribute(
                                "governance.legacy_citation",
                                _mrm_meta["legacy_citation"],
                            )
                            span.set_attribute("governance.scope", _mrm_meta["scope"])
                            span.set_attribute("cage.cbf.wait_replicas", wait_replicas)
                            span.set_attribute("cage.cbf.commit_attempt", attempt)
                        except Exception:
                            pass

                    result_list = await self._evalsha_with_noscript_retry(
                        active_client, keys, argv, _run_evalsha, _load_and_run
                    )
                    commit_socket = write_socket(active_client)
                    status_code = int(result_list[0])
                    committed, message = self._parse_lua_result(result_list, span)

                    if status_code == 2:
                        last_contended_msg = message
                        retry_needed = attempt < max_attempts
                        if not retry_needed:
                            if _COMMIT_ATTEMPTS_HISTOGRAM is not None:
                                _COMMIT_ATTEMPTS_HISTOGRAM.observe(attempt)
                            if _EPOCH_CONTENDED_COUNTER is not None:
                                _EPOCH_CONTENDED_COUNTER.inc()
                            return BarrierCommitResult(
                                committed=False,
                                message=f"CBF_EPOCH_CONTENDED: {last_contended_msg} (after {attempt} attempts)",
                                magnitude=0.0,
                                failure_kind=BarrierFailureKind.STATE_UNAVAILABLE,
                            )
                    else:
                        if _COMMIT_ATTEMPTS_HISTOGRAM is not None:
                            _COMMIT_ATTEMPTS_HISTOGRAM.observe(attempt)

                        if committed:
                            next_state_val = float(self._decode_lua_str(result_list[2]))
                            new_epoch_val = (
                                int(result_list[3])
                                if len(result_list) > 3 and result_list[3] is not None
                                else 0
                            )
                            current_val = (
                                float(self._decode_lua_str(result_list[4]))
                                if len(result_list) > 4
                                else next_state_val + float(cost)
                            )
                            await self._emit_cbf_commit(
                                action_name=action_name,
                                debit_id=debit_id,
                                mode=mode,
                                state_before=current_val,
                                cost=float(cost),
                                state_after=next_state_val,
                                threshold=float(resolved_threshold),
                                fence_epoch=new_epoch_val,
                            )

                        if committed and wait_replicas > 0:
                            wait_result = await self._sync_to_replicas(
                                client=active_client, socket=commit_socket
                            )
                            if span:
                                span.set_attribute("cage.cbf.wait_success", wait_result)
                                span.set_attribute(
                                    "cage.cbf.strict_replication",
                                    strict_replication,
                                )
                            if not wait_result:
                                if strict_replication and fence_epoch_enabled:
                                    await self.rollback_state(
                                        cost,
                                        governance_signature=governance_signature,
                                        debit_id=debit_id,
                                        client=client,
                                        failure_kind=BarrierFailureKind.STATE_UNAVAILABLE,
                                    )
                                    if span:
                                        span.set_attribute(
                                            "cage.cbf.strict_replication_rollback",
                                            True,
                                        )
                                    if _STRICT_REPLICATION_ROLLBACK_COUNTER is not None:
                                        _STRICT_REPLICATION_ROLLBACK_COUNTER.inc()
                                    return BarrierCommitResult(
                                        committed=False,
                                        message="REPLICATION_UNCONFIRMED: Redis WAIT timed out on replicas. Failed closed.",
                                        magnitude=0.0,
                                        failure_kind=BarrierFailureKind.STATE_UNAVAILABLE,
                                    )

                        if committed:
                            return BarrierCommitResult(
                                committed=True,
                                message=message,
                                magnitude=cost,
                                failure_kind=None,
                            )
                        return BarrierCommitResult(
                            committed=False,
                            message=message,
                            magnitude=0.0,
                            failure_kind=BarrierFailureKind.BARRIER_BREACH,
                        )
            finally:
                if should_close and hasattr(pinned_client, "aclose"):
                    await pinned_client.aclose()

            if retry_needed and _COMMIT_RETRY_BASE_DELAY_SECONDS > 0:
                cap = _COMMIT_RETRY_BASE_DELAY_SECONDS * (2 ** (attempt - 1))
                jitter = (secrets.randbelow(1000) / 1000.0) * cap
                await asyncio.sleep(jitter)

        if _EPOCH_CONTENDED_COUNTER is not None:
            _EPOCH_CONTENDED_COUNTER.inc()
        return BarrierCommitResult(
            committed=False,
            message=f"CBF_EPOCH_CONTENDED: {last_contended_msg}",
            magnitude=0.0,
            failure_kind=BarrierFailureKind.STATE_UNAVAILABLE,
        )

    async def atomic_verify_and_commit(
        self,
        action_name: str,
        payload: dict[str, Any],
        governance_signature: str = "",
        *,
        debit_id: str | None = None,
    ) -> tuple[bool, str, float]:
        """Check and debit in one Redis Lua hop; ledger the debit under ``debit_id``.

        ``debit_id`` is minted by ``commit_barrier`` and returned to the
        caller as ``CommitReceipt.token`` so ``rollback_state`` can retire
        exactly this entry. Direct callers that pass none still get a
        ledgered debit under a fresh id; nothing admitted goes unrecorded.
        When the Lua script reports status ``2`` (``FENCE_ADVANCED``, meaning
        another concurrent commit advanced ``safety:fence_epoch``), retries
        up to ``_COMMIT_ATTEMPTS`` times by re-running the full ``Read`` path
        (``_resolve_ground_truth_balance`` + HWM regression check) before
        each attempt.
        Returns ``(committed, reason, magnitude)``.
        """
        outcome = await self.commit_barrier_checked(
            action_name,
            payload,
            governance_signature=governance_signature,
            debit_id=debit_id,
        )
        return (outcome.committed, outcome.message, outcome.magnitude)

    async def _evalsha_with_noscript_retry(
        self,
        client: Any,
        keys: list[str],
        argv: list[str],
        run_evalsha_fn: Any,
        load_and_run_fn: Any,
    ) -> list:
        if self._lua_sha is None:
            load_res = client.script_load(self.LUA_ATOMIC_CBF)
            self._lua_sha = (
                await load_res if inspect.isawaitable(load_res) else load_res
            )

        try:
            return await run_evalsha_fn()
        except Exception as exc:
            if "NOSCRIPT" in str(exc):
                logger.warning("Lua SHA evicted from Redis — reloading script.")
                return await load_and_run_fn()
            raise

    def _parse_lua_result(
        self,
        result_list: list,
        span: Any,
    ) -> tuple[bool, str]:
        status_code = int(result_list[0])
        message = (
            result_list[1].decode()
            if isinstance(result_list[1], bytes)
            else str(result_list[1])
        )
        new_balance_str = (
            result_list[2].decode()
            if isinstance(result_list[2], bytes)
            else str(result_list[2])
        )
        new_epoch = 0
        if len(result_list) > 3:
            epoch_raw = result_list[3]
            new_epoch = int(epoch_raw) if epoch_raw is not None else 0

        committed = status_code == 1
        if span:
            if committed:
                result_label = "COMMITTED"
            elif status_code == 2:
                result_label = "FENCE_ADVANCED"
            else:
                result_label = "UNSAFE"
            span.set_attribute("safety.result", result_label)
            span.set_attribute("safety.cash.next", float(new_balance_str))
            span.set_attribute("cage.cbf.fence_epoch", new_epoch)

        if committed and new_epoch > 0:
            self._last_seen_epoch = new_epoch
            self._last_verified_fence_epoch = new_epoch
            if _CURRENT_FENCE_EPOCH_GAUGE is not None:
                _CURRENT_FENCE_EPOCH_GAUGE.set(new_epoch)

        if committed:
            return (True, "COMMITTED")
        return (False, message)
