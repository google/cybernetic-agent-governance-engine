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

"""Upper-bound safety envelope guard for non-conserved physical-AI ceilings.

Unlike conserved floor-headroom barriers (cash balance, therapeutic serum floor,
spatial separation) modeled by :class:`ControlBarrierFunction`, kinematic
velocity and joint torque thresholds are instantaneous upper bounds
(``measured <= max_limit`` and ``requested_or_projected <= max_limit``):

* Lowering the threshold (``max_velocity_mm_s`` / ``max_joint_torque_nm``)
  strictly tightens admission (``h(x) = max_limit - x``).
* A measured ground-truth / telemetry state already above ``max_limit`` refuses
  all governed actions until telemetry returns within the envelope.
* Repeated in-limit actions do not deplete a conserved Redis balance and are
  admitted idempotently without artificial headroom exhaustion.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import math
from collections.abc import Mapping, Sequence
from typing import Any

from src.cage_physical_ai.invariants import _PHYSICAL_ACTIONS
from src.gateway.governance.constants import ControlRegistry, GovernanceControl
from src.gateway.governance.contracts import InvariantModel
from src.gateway.governance.dependency_slice import (
    ASSEMBLED_PREFIX,
    record_dependency,
    suspend_dependency_capture,
)
from src.gateway.governance.reconciliation.daemon import active_fence_key
from src.gateway.governance.reconciliation.trust import verify_snapshot_signature
from src.gateway.governance.safety import cbf_engine as _cbf_mod
from src.gateway.governance.safety.barrier_tier import (
    BarrierCheckResult,
    BarrierCommitResult,
    BarrierFailureKind,
)
from src.gateway.governance.schemas import thresholds as _thresholds_mod
from src.gateway.infrastructure import redis_client as _infra_redis
from src.gateway.infrastructure.telemetry import get_tracer

logger = logging.getLogger("SafetyLayer")

_DEFAULT_ENVELOPE_SPECS: dict[str, tuple[tuple[str, ...], tuple[str, ...], str]] = {
    "physical_ai.kinematic_velocity": (
        ("velocity_delta_mm_s",),
        ("target_velocity_mm_s", "velocity_mm_s", "velocity"),
        "target velocity",
    ),
    "physical_ai.torque_saturation": (
        ("torque_delta_nm",),
        ("target_torque_nm", "torque_nm"),
        "joint torque",
    ),
}


def _parse_non_negative_finite_float(raw: Any, label: str) -> float:
    """Parse ``raw`` as a finite non-negative float, rejecting bools and NaN/Inf."""
    if isinstance(raw, bool):
        raise ValueError(f"invalid {label} {raw!r} — boolean is not numeric")
    if not isinstance(raw, (int, float)):
        try:
            value = float(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid {label} {raw!r} — must be numeric") from exc
    else:
        value = float(raw)
    if not math.isfinite(value) or value < 0.0:
        raise ValueError(
            f"invalid {label} {raw!r} — must be a finite, non-negative number"
        )
    return value


def _parse_int_or_none(raw: Any) -> int | None:
    if (
        raw is None
        or isinstance(raw, bool)
        or not isinstance(raw, (int, str, bytes, float))
        or _cbf_mod._is_mock(raw)
    ):
        return None
    return int(raw)


class UpperBoundEnvelopeGuard:
    """Reconciler-backed upper-bound ceiling guard implementing ``StructuredBarrierEngine``."""

    def __init__(
        self,
        *,
        invariant: InvariantModel | Any,
        delta_keys: tuple[str, ...] | None = None,
        target_keys: tuple[str, ...] | None = None,
        label: str | None = None,
        claimed_actions: frozenset[str] = _PHYSICAL_ACTIONS,
    ) -> None:
        self._invariant = invariant
        default_delta, default_target, default_label = _DEFAULT_ENVELOPE_SPECS.get(
            getattr(invariant, "invariant_id", ""),
            ((), (), "setpoint"),
        )
        self._delta_keys: tuple[str, ...] = (
            tuple(delta_keys) if delta_keys is not None else default_delta
        )
        self._target_keys: tuple[str, ...] = (
            tuple(target_keys) if target_keys is not None else default_target
        )
        self._label: str = (
            label if label is not None and label.strip() else default_label
        )
        self._claimed_actions: frozenset[str] = frozenset(claimed_actions)
        self._threshold_override: float | None = None
        self._last_seen_epoch: int = 0
        self.tracer: Any = get_tracer("src.cage_physical_ai.safety")

    @property
    def invariant(self) -> Any:
        """Declarative invariant metadata enforced by this guard."""
        return self._invariant

    @property
    def threshold_key(self) -> str:
        """Threshold registry key for the upper-bound ceiling."""
        return str(self._invariant.threshold_key)

    @property
    def redis_key(self) -> str:
        """Telemetry state key derived from invariant metadata."""
        return str(self._invariant.state_key)

    def _resolve_threshold(self) -> float:
        if self._threshold_override is not None:
            ceiling = float(self._threshold_override)
        else:
            with suspend_dependency_capture():
                try:
                    ceiling = float(
                        _thresholds_mod.THRESHOLDS.resolve(
                            self._invariant.threshold_key
                        )
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError(
                        f"Unknown threshold_key {self._invariant.threshold_key!r} on InvariantModel"
                    ) from exc
        if not math.isfinite(ceiling) or ceiling <= 0.0:
            raise ValueError(
                f"invalid upper-bound threshold {ceiling!r} for {self._invariant.threshold_key!r}"
            )
        record_dependency(
            f"{ASSEMBLED_PREFIX}barrier.{self._invariant.invariant_id}.threshold",
            ceiling,
        )
        return ceiling

    @property
    def threshold_value(self) -> float:
        """Resolved positive upper-bound ceiling for this invariant."""
        return self._resolve_threshold()

    @threshold_value.setter
    def threshold_value(self, value: float) -> None:
        ceiling = float(value)
        if not math.isfinite(ceiling) or ceiling <= 0.0:
            raise ValueError(f"upper-bound threshold must be finite > 0, got {value!r}")
        self._threshold_override = ceiling

    def _initial_state_scalar(self) -> float:
        init_val = getattr(self._invariant, "initial_state", None)
        if isinstance(init_val, (int, float)) and not isinstance(init_val, bool):
            val = float(init_val)
            if math.isfinite(val) and val >= 0.0:
                return val
        return 0.0

    def evaluate_barrier(self, state_scalar: float) -> float:
        """Evaluate upper-bound safety margin ``h(x) = max_limit - state_scalar``."""
        return self._resolve_threshold() - float(state_scalar)

    @staticmethod
    def _extract_matching_value(
        payload: Mapping[str, Any],
        keys: tuple[str, ...],
        kind: str,
        label: str,
    ) -> float | None:
        values: list[tuple[str, float]] = []
        for key in keys:
            raw = payload.get(key)
            if raw is not None:
                values.append((key, _parse_non_negative_finite_float(raw, label)))
        if not values:
            return None
        first_k, first_v = values[0]
        for other_k, other_v in values[1:]:
            if other_v != first_v:
                raise ValueError(
                    f"conflicting {label} {kind} keys: "
                    f"{first_k}={first_v!r} vs {other_k}={other_v!r}"
                )
        return first_v

    def _resolve_envelope_request(
        self,
        action_name: str,
        payload: Mapping[str, Any],
        measured_state: float,
    ) -> tuple[float, bool, str | None]:
        """Validate action payload against ``delta_keys`` and ``target_keys``.

        Returns ``(projected_state, has_explicit_target, description)``.
        Checks every present key to prevent multi-key target smuggling or conflicts.
        """
        if action_name not in self._claimed_actions:
            return measured_state, False, None

        delta_val = self._extract_matching_value(
            payload, self._delta_keys, "delta", self._label
        )
        explicit_target = self._extract_matching_value(
            payload, self._target_keys, "target", self._label
        )
        delta_projected = measured_state + delta_val if delta_val is not None else None

        if delta_projected is not None and explicit_target is not None:
            projected = max(delta_projected, explicit_target)
            return (
                projected,
                True,
                f"projected={projected:.2f} (delta_next={delta_projected:.2f}, target={explicit_target:.2f})",
            )
        if delta_projected is not None:
            return (
                delta_projected,
                True,
                f"projected={delta_projected:.2f} (measured={measured_state:.2f} + delta={delta_val:.2f})",
            )
        if explicit_target is not None:
            return explicit_target, True, f"target={explicit_target:.2f}"
        return measured_state, False, None

    def verify_trajectory(
        self,
        trajectory: Sequence[Mapping[str, Any]],
        initial_state: float | None = None,
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Verify a multi-step action trajectory against this upper-bound ceiling."""
        ceiling = self._resolve_threshold()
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
            payload: dict[str, Any] = (
                dict(raw_params) if isinstance(raw_params, Mapping) else {}
            )
            current_valid = math.isfinite(current_state) and current_state >= 0.0
            try:
                next_state, _, _ = self._resolve_envelope_request(
                    action_name,
                    payload,
                    current_state if current_valid else 0.0,
                )
                input_valid = True
            except (TypeError, ValueError):
                next_state = float("nan")
                input_valid = False

            h_t = ceiling - current_state if current_valid else float("nan")
            h_next = (
                ceiling - next_state
                if input_valid and math.isfinite(next_state)
                else float("nan")
            )
            step_safe = (
                current_valid
                and input_valid
                and math.isfinite(h_t)
                and math.isfinite(h_next)
                and current_state <= ceiling
                and next_state <= ceiling
            )
            records.append(
                {
                    "step": idx,
                    "action": action_name,
                    "threshold": ceiling,
                    "state_before": current_state,
                    "state_after": next_state if step_safe else current_state,
                    "h_t": h_t,
                    "h_next": h_next,
                    "safe": step_safe,
                }
            )
            if step_safe:
                current_state = next_state
            else:
                all_safe = False
                break
        return all_safe, records

    @staticmethod
    def _resolve_redis_clients() -> tuple[Any, Any]:
        async_client = (
            _cbf_mod.redis_client
            if _cbf_mod.redis_client is not None
            else _infra_redis.redis_client
        )
        sync_client = (
            _cbf_mod.sync_redis_client
            if _cbf_mod.sync_redis_client is not None
            else _infra_redis.sync_redis_client
        )
        return async_client, sync_client

    async def _read_fence_epoch_and_hwm(self, client: Any) -> tuple[int, int | None]:
        epoch_key = _cbf_mod._REDIS_KEY_FENCE_EPOCH
        hwm_key = _cbf_mod._REDIS_KEY_FENCE_EPOCH_HWM
        if (
            client is not None
            and not _cbf_mod._is_mock(client)
            and hasattr(client, "mget")
        ):
            mget_res = client.mget(epoch_key, hwm_key)
            raw_pair = await mget_res if inspect.isawaitable(mget_res) else mget_res
            if isinstance(raw_pair, (list, tuple)) and len(raw_pair) == 2:
                epoch = _parse_int_or_none(raw_pair[0]) or 0
                hwm = _parse_int_or_none(raw_pair[1]) or 0
                return epoch, hwm

        raw_epoch_res = client.get(epoch_key)
        raw_epoch = (
            await raw_epoch_res if inspect.isawaitable(raw_epoch_res) else raw_epoch_res
        )
        epoch = _parse_int_or_none(raw_epoch) or 0
        hwm_opt: int | None = None
        if client is not None and hasattr(client, "get"):
            try:
                raw_hwm_res = client.get(hwm_key)
                raw_hwm = (
                    await raw_hwm_res
                    if inspect.isawaitable(raw_hwm_res)
                    else raw_hwm_res
                )
                hwm_opt = _parse_int_or_none(raw_hwm)
            except Exception as exc:
                logger.warning("Could not read fence epoch HWM from Redis: %s", exc)
        return epoch, hwm_opt

    async def _check_fence_epoch(
        self,
        raw_client: Any,
        current_epoch: int,
        *,
        pre_read_hwm: int | None,
        seen_floor: int,
    ) -> tuple[bool, str]:
        hwm = seen_floor
        if pre_read_hwm is not None:
            hwm = max(hwm, pre_read_hwm)
        elif raw_client is not None and hasattr(raw_client, "get"):
            try:
                raw_hwm = raw_client.get(_cbf_mod._REDIS_KEY_FENCE_EPOCH_HWM)
                if inspect.isawaitable(raw_hwm):
                    raw_hwm = await raw_hwm
                parsed_hwm = _parse_int_or_none(raw_hwm)
                if parsed_hwm is not None:
                    hwm = max(hwm, parsed_hwm)
            except Exception as exc:
                logger.warning("Could not read fence epoch HWM from Redis: %s", exc)

        if current_epoch < hwm:
            return (
                False,
                f"epoch={current_epoch} < last_seen={hwm} "
                "(possible failover to stale replica)",
            )

        self._last_seen_epoch = max(self._last_seen_epoch, current_epoch)
        if (
            raw_client is not None
            and current_epoch > 0
            and (pre_read_hwm is None or current_epoch > pre_read_hwm)
            and hasattr(raw_client, "eval")
            and not _cbf_mod._is_mock(raw_client)
        ):
            try:
                eval_res = raw_client.eval(
                    "local cur = tonumber(redis.call('GET', KEYS[1]) or '0'); "
                    "local val = tonumber(ARGV[1]); "
                    "if val > cur then redis.call('SET', KEYS[1], tostring(val)) end; "
                    "return 1",
                    1,
                    _cbf_mod._REDIS_KEY_FENCE_EPOCH_HWM,
                    str(current_epoch),
                )
                if inspect.isawaitable(eval_res):
                    await eval_res
            except Exception as exc:
                logger.warning("Could not advance fence epoch HWM in Redis: %s", exc)
        return True, "OK"

    async def _validate_sequence(
        self, incoming_sequence: int, sync_redis: Any
    ) -> tuple[bool, str]:
        if (
            isinstance(incoming_sequence, bool)
            or not isinstance(incoming_sequence, int)
            or incoming_sequence < 0
        ):
            return False, f"invalid sequence={incoming_sequence}"
        seq_key = _cbf_mod._sequence_last_accepted_key(self._invariant.invariant_id)
        try:
            eval_res = await asyncio.to_thread(
                sync_redis.eval,
                _cbf_mod._SEQUENCE_ADVANCE_LUA,
                1,
                seq_key,
                str(incoming_sequence),
            )
            if _cbf_mod._is_mock(eval_res) and incoming_sequence == 0:
                raw_last = sync_redis.get(seq_key)
                if raw_last is None or _cbf_mod._is_mock(raw_last):
                    return True, "OK"
                last_val = int(raw_last)
                if incoming_sequence < last_val:
                    return (
                        False,
                        f"sequence={incoming_sequence} < last_accepted={last_val}",
                    )
                return True, "OK"
            accepted, last_accepted = eval_res
            if int(accepted) != 1:
                return (
                    False,
                    f"sequence={incoming_sequence} < last_accepted={int(last_accepted)}",
                )
            return True, "OK"
        except Exception as exc:
            return False, f"validation error (fail-closed): {exc}"

    async def _read_active_reconciliation_fence(
        self, async_redis: Any
    ) -> tuple[int, str] | None:
        if async_redis is None:
            return None
        try:
            client = await _cbf_mod._get_raw_redis(async_redis)
            if _cbf_mod._is_mock(client):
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
                        return ep, fid.strip()
            cbf_epoch_raw = client.get("safety:cbf_fence_epoch")
            if inspect.isawaitable(cbf_epoch_raw):
                cbf_epoch_raw = await cbf_epoch_raw
            ep_int = _parse_int_or_none(cbf_epoch_raw)
            if ep_int is not None and ep_int >= 1:
                return ep_int, f"{self._invariant.invariant_id}:epoch:{ep_int}"
        except Exception:
            return None
        return None

    async def _read_guard_state(self) -> dict[str, Any]:
        """Read measured telemetry preferring externally reconciled signed state."""
        async_redis, sync_redis = self._resolve_redis_clients()
        if async_redis is None:
            raise RuntimeError("Redis client unavailable.")

        max_read_attempts = 8
        strict_mode = _cbf_mod._is_cbf_strict_mode()
        enforcing = _cbf_mod._is_enforcing_cbf()

        try:
            for read_attempt in range(max_read_attempts):
                raw_client = await _cbf_mod._get_raw_redis(async_redis)
                seen_before = self._last_seen_epoch
                if raw_client is not None and not _cbf_mod._is_mock(raw_client):
                    epoch_before, hwm_before = await self._read_fence_epoch_and_hwm(
                        raw_client
                    )
                else:
                    epoch_before, hwm_before = seen_before, 0

                verified = await asyncio.to_thread(
                    _cbf_mod._read_verified_snapshot_with_trust,
                    sync_redis,
                    self._invariant.invariant_id,
                )
                if verified is None or not verified.is_valid:
                    break

                scalar_val = float(verified.state_scalar)
                if verified.signature:
                    try:
                        sig_valid = verify_snapshot_signature(
                            verified,
                            expected_invariant_id=self._invariant.invariant_id,
                        )
                        if not sig_valid:
                            return {
                                "state_scalar": None,
                                "source": "signature_invalid",
                                "fence_epoch": 0,
                                "reason": "reconciled snapshot signature invalid",
                            }

                        seq_num = getattr(verified, "sequence", 0)
                        if _cbf_mod._is_replay_defense_enabled():
                            seq_ok, seq_reason = await self._validate_sequence(
                                seq_num if isinstance(seq_num, int) else -1,
                                sync_redis,
                            )
                            if not seq_ok:
                                return {
                                    "state_scalar": None,
                                    "source": "sequence_regression",
                                    "fence_epoch": 0,
                                    "reason": seq_reason,
                                }

                        fence_epoch, redis_hwm = await self._read_fence_epoch_and_hwm(
                            raw_client
                        )
                        if _cbf_mod._is_fence_epoch_enabled():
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
                            epoch_ok, epoch_reason = await self._check_fence_epoch(
                                raw_client,
                                fence_epoch,
                                pre_read_hwm=redis_hwm,
                                seen_floor=effective_floor,
                            )
                            if not epoch_ok:
                                return {
                                    "state_scalar": None,
                                    "source": "epoch_regression",
                                    "fence_epoch": fence_epoch,
                                    "epoch_reason": epoch_reason,
                                }

                        return {
                            "state_scalar": scalar_val,
                            "source": "reconciled",
                            "fence_epoch": fence_epoch,
                            "sequence": seq_num,
                        }
                    except Exception as sig_exc:
                        if isinstance(sig_exc, _cbf_mod.GroundTruthUnavailableError):
                            raise
                        if strict_mode:
                            raise _cbf_mod.GroundTruthIntegrityError(
                                f"Cannot verify ground truth — action rejected. "
                                f"KMS verification failed: {type(sig_exc).__name__}",
                                cause=sig_exc,
                            ) from sig_exc
                        break
                else:
                    if enforcing:
                        return {
                            "state_scalar": None,
                            "source": "unsigned_production_snapshot",
                            "fence_epoch": 0,
                            "reason": "reconciled snapshot unsigned in production",
                        }
                    return {
                        "state_scalar": scalar_val,
                        "source": "reconciled_unsigned",
                        "fence_epoch": 0,
                        "sequence": getattr(verified, "sequence", 0),
                    }
        except Exception as recon_exc:
            if isinstance(recon_exc, _cbf_mod.GroundTruthUnavailableError):
                raise
            if strict_mode:
                raise _cbf_mod.GroundTruthUnavailableError(
                    f"Cannot verify ground truth — action rejected. "
                    f"Reconciliation read failed: {type(recon_exc).__name__}",
                    cause=recon_exc,
                ) from recon_exc

        if strict_mode:
            active_fence = await self._read_active_reconciliation_fence(async_redis)
            if active_fence is not None:
                f_epoch, f_id = active_fence
                return {
                    "state_scalar": None,
                    "source": "reconciliation_fenced",
                    "fence_epoch": f_epoch,
                    "reason": (
                        "unverified self_reported state in strict mode; "
                        f"RECONCILIATION_FENCE_ACTIVE (fence_id={f_id}, fence_epoch={f_epoch})"
                    ),
                }
            return {
                "state_scalar": None,
                "source": "self_reported",
                "fence_epoch": 0,
                "reason": "unverified self_reported state in strict mode",
            }

        for read_attempt in range(max_read_attempts):
            seen_before = self._last_seen_epoch
            client = await _cbf_mod._get_raw_redis(async_redis)
            is_mock_client = _cbf_mod._is_mock(client)
            pipe_ctx = client.pipeline(transaction=not is_mock_client)
            if inspect.isawaitable(pipe_ctx):
                pipe_ctx = await pipe_ctx
            async with pipe_ctx as pipe:
                pipe.get(self.redis_key)
                pipe.get(_cbf_mod._REDIS_KEY_FENCE_EPOCH)
                if not is_mock_client:
                    pipe.get(_cbf_mod._REDIS_KEY_FENCE_EPOCH_HWM)
                results = await pipe.execute()
                if inspect.isawaitable(results):
                    results = await results
            raw_state = results[0]
            raw_epoch = results[1]
            raw_hwm = results[2] if len(results) > 2 else None

            if raw_state is not None:
                try:
                    current_state = float(raw_state)
                except (TypeError, ValueError) as exc:
                    return {
                        "state_scalar": None,
                        "source": "corrupt_state",
                        "fence_epoch": 0,
                        "reason": f"corrupt telemetry state in {self.redis_key!r}: {exc}",
                    }
            else:
                current_state = self._initial_state_scalar()

            current_epoch = _parse_int_or_none(raw_epoch) or 0
            redis_hwm = (
                (_parse_int_or_none(raw_hwm) or 0)
                if not is_mock_client
                else _parse_int_or_none(raw_hwm)
            )

            if _cbf_mod._is_fence_epoch_enabled():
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
                epoch_ok, epoch_reason = await self._check_fence_epoch(
                    client,
                    current_epoch,
                    pre_read_hwm=redis_hwm,
                    seen_floor=effective_floor,
                )
                if not epoch_ok:
                    return {
                        "state_scalar": None,
                        "source": "epoch_regression",
                        "fence_epoch": current_epoch,
                        "epoch_reason": epoch_reason,
                    }

            return {
                "state_scalar": current_state,
                "source": "self_reported",
                "fence_epoch": current_epoch,
            }

        raise RuntimeError("Unreachable upper-bound guard read state.")

    @staticmethod
    def _classify_state_rejection(state: dict[str, Any]) -> BarrierCheckResult:
        source = str(state.get("source", "unknown"))
        _mrm_meta = ControlRegistry().get_mapping(
            GovernanceControl.TRADITIONAL_MRM_VALIDATION
        )
        prefix = f"[{GovernanceControl.TRADITIONAL_MRM_VALIDATION.value}] {_mrm_meta['primary_framework']} Violation"

        if source == "epoch_regression":
            epoch_reason = state.get("epoch_reason", "unknown")
            fence_epoch = state.get("fence_epoch", 0)
            return BarrierCheckResult(
                safe=False,
                message=(
                    f"{prefix}: R-05 Fence epoch regression detected "
                    f"(epoch={fence_epoch}). Reason: {epoch_reason}. Fail-closed."
                ),
                failure_kind=BarrierFailureKind.RECONCILIATION_DRIFT,
            )

        if source == "reconciliation_fenced":
            reason = state.get("reason") or "active reconciliation fence"
            return BarrierCheckResult(
                safe=False,
                message=f"{prefix}: Ground truth verification failed ({source}): {reason}. Fail-closed.",
                failure_kind=BarrierFailureKind.RECONCILIATION_DRIFT,
            )

        if source in (
            "sequence_regression",
            "signature_invalid",
            "unsigned_production_snapshot",
        ):
            reason = state.get("reason") or f"reconciled state rejected ({source})"
            return BarrierCheckResult(
                safe=False,
                message=f"{prefix}: Ground truth verification failed ({source}): {reason}. Fail-closed.",
                failure_kind=BarrierFailureKind.INTEGRITY_VIOLATION,
            )

        if source == "corrupt_state":
            reason = state.get("reason") or "corrupt telemetry state"
            return BarrierCheckResult(
                safe=False,
                message=f"{prefix}: {reason}. Fail-closed.",
                failure_kind=BarrierFailureKind.STATE_UNAVAILABLE,
            )

        reason = state.get("reason") or f"RECONCILIATION_UNAVAILABLE ({source})"
        return BarrierCheckResult(
            safe=False,
            message=f"RECONCILIATION_UNAVAILABLE: {reason}. Fail-closed.",
            failure_kind=BarrierFailureKind.RECONCILIATION_UNAVAILABLE,
        )

    def _evaluate_envelope(
        self,
        action_name: str,
        payload: dict[str, Any],
        measured_state: float,
    ) -> BarrierCheckResult:
        _mrm_meta = ControlRegistry().get_mapping(
            GovernanceControl.TRADITIONAL_MRM_VALIDATION
        )
        prefix = f"[{GovernanceControl.TRADITIONAL_MRM_VALIDATION.value}] {_mrm_meta['primary_framework']} Violation"
        ceiling = self._resolve_threshold()

        if not math.isfinite(measured_state) or measured_state < 0.0:
            return BarrierCheckResult(
                safe=False,
                message=(
                    f"{prefix}: invalid measured {self._label} telemetry "
                    f"{measured_state!r} — must be finite and non-negative."
                ),
                failure_kind=BarrierFailureKind.BARRIER_BREACH,
            )

        try:
            projected, has_explicit_target, desc = self._resolve_envelope_request(
                action_name, payload, measured_state
            )
        except (TypeError, ValueError) as exc:
            logger.warning("Upper-bound envelope rejected action: %s", exc)
            return BarrierCheckResult(
                safe=False,
                message=f"{prefix}: {exc}",
                failure_kind=BarrierFailureKind.BARRIER_BREACH,
            )

        if measured_state > ceiling:
            margin = ceiling - measured_state
            return BarrierCheckResult(
                safe=False,
                message=(
                    f"{prefix}: Upper-Bound Safety Violation "
                    f"({self._invariant.invariant_id}). measured={measured_state:.2f} > "
                    f"max={ceiling:.2f} (h={margin:.2f})"
                ),
                failure_kind=BarrierFailureKind.BARRIER_BREACH,
            )

        if has_explicit_target and projected > ceiling:
            margin = ceiling - projected
            return BarrierCheckResult(
                safe=False,
                message=(
                    f"{prefix}: Upper-Bound Safety Violation "
                    f"({self._invariant.invariant_id}). {desc or f'projected={projected:.2f}'} > "
                    f"max={ceiling:.2f} (h(next)={margin:.2f})"
                ),
                failure_kind=BarrierFailureKind.BARRIER_BREACH,
            )

        return BarrierCheckResult(safe=True, message="SAFE")

    async def admissible_cost(self) -> float | None:
        """Largest positive delta still admissible below the ceiling right now.

        Returns ``max(0.0, max_limit - measured)`` when ground truth is valid and
        available, or ``None`` when state is unavailable/untrusted.
        """
        try:
            state = await self._read_guard_state()
        except _cbf_mod.GroundTruthUnavailableError:
            return None
        source = state.get("source")
        scalar = state.get("state_scalar")
        if scalar is None or source not in (
            "reconciled",
            "reconciled_unsigned",
            "self_reported",
        ):
            return None
        measured = float(scalar)
        if not math.isfinite(measured) or measured < 0.0:
            return None
        bound = self._resolve_threshold() - measured
        return bound if math.isfinite(bound) and bound > 0.0 else 0.0

    async def check_barrier(
        self, action_name: str, payload: dict[str, Any]
    ) -> BarrierCheckResult:
        """Side-effect-free structured upper-bound envelope check."""
        try:
            state = await self._read_guard_state()
        except _cbf_mod.GroundTruthIntegrityError as gt_exc:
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
        except _cbf_mod.GroundTruthUnavailableError as gt_exc:
            return BarrierCheckResult(
                safe=False,
                message=f"RECONCILIATION_UNAVAILABLE: {gt_exc}",
                failure_kind=BarrierFailureKind.RECONCILIATION_UNAVAILABLE,
            )

        source = str(state.get("source", "unknown"))
        if state.get("state_scalar") is None or source not in (
            "reconciled",
            "reconciled_unsigned",
            "self_reported",
        ):
            return self._classify_state_rejection(state)

        measured_state = float(state["state_scalar"])
        if self.tracer:
            with self.tracer.start_as_current_span("safety.upper_bound_check") as span:
                span.set_attribute("safety.invariant_id", self._invariant.invariant_id)
                span.set_attribute("safety.measured_state", measured_state)
                span.set_attribute("safety.balance.source", source)
                outcome = self._evaluate_envelope(action_name, payload, measured_state)
                span.set_attribute("safety.result", outcome.message)
                return outcome
        return self._evaluate_envelope(action_name, payload, measured_state)

    async def verify_action(self, action_name: str, payload: dict[str, Any]) -> str:
        """Side-effect-free preview returning ``"SAFE"`` or a refusal reason."""
        outcome = await self.check_barrier(action_name, payload)
        return "SAFE" if outcome.safe else outcome.message

    async def commit_barrier_checked(
        self,
        action_name: str,
        payload: dict[str, Any],
        governance_signature: str = "",
        *,
        debit_id: str | None = None,
    ) -> BarrierCommitResult:
        """Evaluate the upper-bound envelope and admit without depleting Redis state."""
        del governance_signature, debit_id
        outcome = await self.check_barrier(action_name, payload)
        if not outcome.safe:
            assert outcome.failure_kind is not None
            return BarrierCommitResult(
                committed=False,
                message=outcome.message,
                magnitude=0.0,
                failure_kind=outcome.failure_kind,
            )
        return BarrierCommitResult(
            committed=True,
            message="SAFE",
            magnitude=0.0,
            failure_kind=None,
        )

    async def atomic_verify_and_commit(
        self,
        action_name: str,
        payload: dict[str, Any],
        governance_signature: str = "",
        *,
        debit_id: str | None = None,
    ) -> tuple[bool, str, float]:
        """Compatibility wrapper around :meth:`commit_barrier_checked`."""
        outcome = await self.commit_barrier_checked(
            action_name,
            payload,
            governance_signature,
            debit_id=debit_id,
        )
        return outcome.committed, outcome.message, outcome.magnitude

    async def rollback_state(
        self,
        magnitude: float,
        governance_signature: str | None = None,
        *,
        debit_id: str | None = None,
    ) -> None:
        """No-op rollback because upper-bound ceiling checks mutate no Redis state."""
        del magnitude, governance_signature, debit_id
        return None

    async def confirm_debit(self, debit_id: str, *, client: Any = None) -> bool:
        """No-op debit confirmation because upper-bound guards ledger no debits."""
        del debit_id, client
        return True


__all__ = ["UpperBoundEnvelopeGuard"]
