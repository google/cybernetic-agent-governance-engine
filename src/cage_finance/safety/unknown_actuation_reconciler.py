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

"""Same-day reconciliation and reclamation for UNKNOWN fiscal reservations.

When an actuation ends with ``ActuationOutcome.UNKNOWN`` (broker timeout, 5xx,
or ambiguous status), :class:`FiscalLimitGuard.confirm` holds the trade amount
against ``fiscal:daily_limit:{YYYY-MM-DD}`` so daily capacity cannot be
over-spent. Without reconciliation, a broker non-fill holds capacity for the
remainder of the UTC day without a resolution path or alarm (POAM-2026-232
Stage 2).

This module queries the broker by ``idempotency_key`` (``client_order_id``):

* ``FILLED``        -> finalizes the spend (leaves daily counter intact, clears unverified entry, updates ledger ``EXECUTED``)
* ``NOT_EXECUTED``  -> reclaims the confirmed fiscal capacity cleanly and updates ledger ``BLOCKED``
* ``INDETERMINATE`` -> keeps the reservation held; if older than ``max_age_seconds``, reports it as aged unresolved and fires alerts
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import math
import os
import time
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass
from typing import Any

from src.cage_finance.safety.broker_order_lookup import (
    BrokerOrderLookupResult,
    BrokerOrderStatus,
    lookup_broker_order_status,
)
from src.cage_finance.safety.fiscal_limit_guard import (
    FiscalLimitGuard,
    UnverifiedUnknownReservation,
)
from src.gateway.governance.execution_idempotency import (
    SHARED_CALLER,
    ExecutionLedger,
    ExecutionStatus,
    ResolveUnknownStatus,
)

logger = logging.getLogger(__name__)

DEFAULT_UNKNOWN_ACTUATION_MAX_AGE_SECONDS = 300.0
DEFAULT_UNKNOWN_RECONCILER_INTERVAL_SECONDS = 60.0
UNKNOWN_RECONCILER_INTERVAL_ENV_VAR = "CAGE_UNKNOWN_RECONCILER_INTERVAL_S"

LookupFn = Callable[[str], Awaitable[BrokerOrderLookupResult]]
AgedAlertCallback = Callable[[list[UnverifiedUnknownReservation]], Awaitable[Any] | Any]


@dataclass(frozen=True)
class ReconcileUnknownReport:
    """Summary of one reconciliation pass over confirmed UNKNOWN reservations."""

    checked: int
    settled_executed: tuple[str, ...]
    settled_reclaimed: tuple[str, ...]
    still_indeterminate: tuple[str, ...]
    aged_unresolved: tuple[UnverifiedUnknownReservation, ...]
    conflicts: tuple[str, ...] = ()
    failed_settlements: tuple[str, ...] = ()


def _emit_unknown_event(governor_metrics: Any | None, outcome: str) -> None:
    if governor_metrics is not None and hasattr(
        governor_metrics, "unknown_actuation_event"
    ):
        governor_metrics.unknown_actuation_event(outcome)


def _record_aged_if_due(
    entry: UnverifiedUnknownReservation,
    *,
    current_time: float,
    max_age_seconds: float,
    aged_unresolved: list[UnverifiedUnknownReservation],
) -> None:
    age_s = current_time - entry.confirmed_at
    if age_s >= max_age_seconds:
        aged_unresolved.append(entry)
        logger.error(
            "[unknown_reconciler] Aged unresolved UNKNOWN actuation tx=%s symbol=%s amount=%.2f age=%.1fs",
            entry.idempotency_key,
            entry.symbol,
            entry.amount_usd,
            age_s,
        )


async def reconcile_unknown_actuations(
    fiscal_guard: FiscalLimitGuard,
    *,
    execution_ledger: ExecutionLedger | None = None,
    action: str = "execute_trade",
    caller_identity: str = SHARED_CALLER,
    lookup_fn: LookupFn = lookup_broker_order_status,
    max_age_seconds: float = DEFAULT_UNKNOWN_ACTUATION_MAX_AGE_SECONDS,
    governor_metrics: Any | None = None,
    on_aged_unresolved: AgedAlertCallback | None = None,
    now: float | None = None,
) -> ReconcileUnknownReport:
    """Reconcile all confirmed-but-unverified UNKNOWN fiscal reservations against broker lookup."""
    current_time = time.time() if now is None else float(now)
    pending = await fiscal_guard.list_unverified_unknown(now=current_time)

    settled_executed: list[str] = []
    settled_reclaimed: list[str] = []
    still_indeterminate: list[str] = []
    conflicts: list[str] = []
    failed_settlements: list[str] = []
    aged_unresolved: list[UnverifiedUnknownReservation] = []

    for entry in pending:
        try:
            lookup = await lookup_fn(entry.idempotency_key)
        except Exception as exc:
            logger.error(
                "[unknown_reconciler] Broker lookup error for %s (%s): %s",
                entry.idempotency_key,
                type(exc).__name__,
                exc,
            )
            lookup = BrokerOrderLookupResult(
                BrokerOrderStatus.INDETERMINATE,
                detail=f"{type(exc).__name__}: {exc}",
            )

        if lookup.status in (BrokerOrderStatus.FILLED, BrokerOrderStatus.NOT_EXECUTED):
            executed = lookup.status is BrokerOrderStatus.FILLED
            target_status = (
                ExecutionStatus.EXECUTED if executed else ExecutionStatus.BLOCKED
            )
            outcome_text = (
                f"EXECUTED (reconciled): {entry.symbol} x {entry.amount_usd:.2f} "
                f"({lookup.detail})"
                if executed
                else f"BLOCKED (reclaimed): {entry.symbol} x {entry.amount_usd:.2f} "
                f"({lookup.detail})"
            )

            # Resolve ExecutionLedger BEFORE settling FiscalLimitGuard so we never
            # drop fiscal:unverified_unknown or free budget before ledger confirmation.
            if execution_ledger is None:
                logger.error(
                    "[unknown_reconciler] Refusing fiscal settlement for tx=%s without an active ExecutionLedger; keeping reservation pending",
                    entry.idempotency_key,
                )
                failed_settlements.append(entry.idempotency_key)
                _emit_unknown_event(governor_metrics, "settlement_failed")
                _record_aged_if_due(
                    entry,
                    current_time=current_time,
                    max_age_seconds=max_age_seconds,
                    aged_unresolved=aged_unresolved,
                )
                continue

            try:
                ledger_result = await execution_ledger.resolve_unknown_result(
                    action,
                    caller_identity,
                    entry.idempotency_key,
                    status=target_status,
                    outcome=outcome_text,
                )
            except Exception as exc:
                logger.error(
                    "[unknown_reconciler] ExecutionLedger error resolving tx=%s (%s): %s",
                    entry.idempotency_key,
                    type(exc).__name__,
                    exc,
                )
                failed_settlements.append(entry.idempotency_key)
                _emit_unknown_event(governor_metrics, "settlement_failed")
                _record_aged_if_due(
                    entry,
                    current_time=current_time,
                    max_age_seconds=max_age_seconds,
                    aged_unresolved=aged_unresolved,
                )
                continue

            if not ledger_result.ok:
                if ledger_result.status is ResolveUnknownStatus.CONFLICT:
                    logger.critical(
                        "[unknown_reconciler] Status conflict for tx=%s: %s; keeping reservation pending",
                        entry.idempotency_key,
                        ledger_result.detail,
                    )
                    conflicts.append(entry.idempotency_key)
                    _emit_unknown_event(governor_metrics, "conflict")
                else:
                    logger.error(
                        "[unknown_reconciler] ExecutionLedger resolution failed for tx=%s (%s): %s; deferring fiscal settlement",
                        entry.idempotency_key,
                        ledger_result.status.value,
                        ledger_result.detail,
                    )
                    failed_settlements.append(entry.idempotency_key)
                    _emit_unknown_event(governor_metrics, "settlement_failed")
                _record_aged_if_due(
                    entry,
                    current_time=current_time,
                    max_age_seconds=max_age_seconds,
                    aged_unresolved=aged_unresolved,
                )
                continue

            try:
                settled = await fiscal_guard.settle_unknown(
                    entry.idempotency_key, executed=executed
                )
            except Exception as exc:
                logger.error(
                    "[unknown_reconciler] FiscalLimitGuard.settle_unknown raised for tx=%s (%s): %s",
                    entry.idempotency_key,
                    type(exc).__name__,
                    exc,
                )
                settled = False

            if not settled:
                logger.error(
                    "[unknown_reconciler] Fiscal settlement did not complete for tx=%s after ledger %s; will retry",
                    entry.idempotency_key,
                    ledger_result.status.value,
                )
                failed_settlements.append(entry.idempotency_key)
                _emit_unknown_event(governor_metrics, "settlement_failed")
                _record_aged_if_due(
                    entry,
                    current_time=current_time,
                    max_age_seconds=max_age_seconds,
                    aged_unresolved=aged_unresolved,
                )
                continue

            if executed:
                settled_executed.append(entry.idempotency_key)
                _emit_unknown_event(governor_metrics, "settled_executed")
            else:
                settled_reclaimed.append(entry.idempotency_key)
                _emit_unknown_event(governor_metrics, "settled_reclaimed")
        else:
            still_indeterminate.append(entry.idempotency_key)
            _emit_unknown_event(governor_metrics, "indeterminate")
            _record_aged_if_due(
                entry,
                current_time=current_time,
                max_age_seconds=max_age_seconds,
                aged_unresolved=aged_unresolved,
            )

    if governor_metrics is not None and hasattr(
        governor_metrics, "set_aged_unknown_actuations"
    ):
        governor_metrics.set_aged_unknown_actuations(len(aged_unresolved))

    if aged_unresolved and on_aged_unresolved is not None:
        callback_res = on_aged_unresolved(aged_unresolved)
        if inspect.isawaitable(callback_res):
            await callback_res

    return ReconcileUnknownReport(
        checked=len(pending),
        settled_executed=tuple(settled_executed),
        settled_reclaimed=tuple(settled_reclaimed),
        still_indeterminate=tuple(still_indeterminate),
        aged_unresolved=tuple(aged_unresolved),
        conflicts=tuple(conflicts),
        failed_settlements=tuple(failed_settlements),
    )


def unknown_reconciler_interval_seconds(
    default: float = DEFAULT_UNKNOWN_RECONCILER_INTERVAL_SECONDS,
) -> float:
    """Resolve and validate the unknown-actuation reconciler poll interval in seconds."""
    raw = os.environ.get(UNKNOWN_RECONCILER_INTERVAL_ENV_VAR, "").strip()
    if not raw:
        val = float(default)
    else:
        try:
            val = float(raw)
        except ValueError as exc:
            raise ValueError(
                f"{UNKNOWN_RECONCILER_INTERVAL_ENV_VAR} must be a positive finite number, got {raw!r}"
            ) from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(
            f"{UNKNOWN_RECONCILER_INTERVAL_ENV_VAR} must be finite and > 0, got {val!r}"
        )
    return val


def _default_execution_ledger() -> ExecutionLedger | None:
    from src.gateway.governance.execution_idempotency import (
        get_active_execution_ledger,
    )

    return get_active_execution_ledger()


def _default_governor_metrics() -> Any:
    from src.gateway.governance.governor.metrics import governor_metrics

    return governor_metrics()


class UnknownActuationReconcilerWorker:
    """Periodic background worker reconciling confirmed UNKNOWN fiscal reservations."""

    def __init__(
        self,
        fiscal_guard: FiscalLimitGuard,
        *,
        execution_ledger: ExecutionLedger | None = None,
        action: str = "execute_trade",
        caller_identity: str = SHARED_CALLER,
        lookup_fn: LookupFn = lookup_broker_order_status,
        max_age_seconds: float = DEFAULT_UNKNOWN_ACTUATION_MAX_AGE_SECONDS,
        poll_interval_seconds: float | None = None,
        governor_metrics: Any | None = None,
        on_aged_unresolved: AgedAlertCallback | None = None,
    ) -> None:
        self._fiscal_guard = fiscal_guard
        self._execution_ledger = execution_ledger
        self._action = action
        self._caller_identity = caller_identity
        self._lookup_fn = lookup_fn
        self._max_age_seconds = max_age_seconds
        self._poll_interval_seconds = (
            unknown_reconciler_interval_seconds()
            if poll_interval_seconds is None
            else float(poll_interval_seconds)
        )
        if (
            not math.isfinite(self._poll_interval_seconds)
            or self._poll_interval_seconds <= 0.0
        ):
            raise ValueError(
                f"poll_interval_seconds must be finite and > 0, got {self._poll_interval_seconds!r}"
            )
        self._governor_metrics = governor_metrics
        self._on_aged_unresolved = on_aged_unresolved

    async def run_once(self, *, now: float | None = None) -> ReconcileUnknownReport:
        """Execute a single reconciliation sweep over pending UNKNOWN holds."""
        ledger = (
            self._execution_ledger
            if self._execution_ledger is not None
            else _default_execution_ledger()
        )
        metrics = (
            self._governor_metrics
            if self._governor_metrics is not None
            else _default_governor_metrics()
        )
        return await reconcile_unknown_actuations(
            self._fiscal_guard,
            execution_ledger=ledger,
            action=self._action,
            caller_identity=self._caller_identity,
            lookup_fn=self._lookup_fn,
            max_age_seconds=self._max_age_seconds,
            governor_metrics=metrics,
            on_aged_unresolved=self._on_aged_unresolved,
            now=now,
        )

    async def run_forever(self) -> None:
        """Background loop registered via ``PluginContribution.background_tasks``."""
        logger.info(
            "[unknown_reconciler] Background reconciliation worker started (interval=%.1fs)",
            self._poll_interval_seconds,
        )
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error(
                    "[unknown_reconciler] Background reconciliation sweep failed (%s): %s",
                    type(exc).__name__,
                    exc,
                )
            await asyncio.sleep(self._poll_interval_seconds)


def make_unknown_actuation_reconciler_worker(
    fiscal_guard: FiscalLimitGuard,
    *,
    poll_interval_seconds: float | None = None,
) -> Callable[[], Coroutine[Any, Any, None]]:
    """Build a zero-arg background coroutine factory for plugin lifespan registration."""
    worker = UnknownActuationReconcilerWorker(
        fiscal_guard,
        poll_interval_seconds=poll_interval_seconds,
    )
    return worker.run_forever
