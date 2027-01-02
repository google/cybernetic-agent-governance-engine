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

"""Bounding contract tier for execute_trade_bounded governance.

Phase 5 implementation per plans/phase_5_autonomous_trading_plan.md.
Evaluates all 10 bounding contracts (B1-B10) as a Phase 1 tier.
"""

import logging
from typing import Any

from src.cage_finance.safety.bounding.models import (
    BoundedTradeRequest,
    ContractResult,
    ContractSeverity,
)
from src.cage_finance.safety.bounding.registry import BoundingContractRegistry
from src.gateway.governance.contracts import (
    ReadOnlyTier,
    Violation,
    ViolationKind,
)
from src.gateway.governance.dependency_slice import resolve_assembled_from

logger = logging.getLogger(__name__)

#: The server-bound params this tier reads: ``drawdown`` (measured state) and
#: ``trader_role`` (who trades, bound from the verified caller identity, for
#: the audit trail). The finance plugin's ``execute_trade_bounded``
#: server-input resolver owns them, so the gateway drops any caller value and
#: binds its own on every path (previews and the committing run).
BOUNDING_SERVER_INPUT_KEYS: frozenset[str] = frozenset({"drawdown", "trader_role"})


def bound_drawdown_fraction(params: dict[str, Any]) -> float | None:
    """Return the bound daily drawdown as a fraction, or ``None``.

    ``drawdown`` is the percent the finance resolver measures from one
    verified NAV snapshot; B2's ``drawdown.limit`` is a fraction. A missing or
    non-numeric value is ``None`` and a non-finite one stays non-finite, so B2
    refuses both.
    """
    raw = params.get("drawdown")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    return float(raw) / 100.0


class BoundingContractTierPlugin(ReadOnlyTier):
    """Bounding contract tier (phase 1, order 2).

    Evaluates all enabled bounding contracts (B1-B10) for execute_trade_bounded actions.
    Runs early in Phase 1 to fail-fast on safety/compliance invariants before heavier
    operations like CBF or causal analysis.

    Per Phase 5 Master Plan Section 3.1:
    - Position: Phase 1, order 2 (after FTRA boundary, before CBF)
    - Claims: execute_trade_bounded action only
    - Converts ContractResult → Violation
    - HARD_BLOCK severity → ViolationKind.HARD
    - HITL_ESCALATE severity → ViolationKind.HITL (parks in DeferQueue)

    B2 reads ``drawdown`` and the audit trail ``trader_role``
    (:data:`BOUNDING_SERVER_INPUT_KEYS`), which only the gateway sets; the
    request fields are the caller's order.
    """

    revalidated_after_approval = True

    #: Server-bound params this tier reads (see the module constant).
    server_input_keys: frozenset[str] = BOUNDING_SERVER_INPUT_KEYS

    def __init__(self, registry: BoundingContractRegistry):
        """Initialize with bounding contract registry.

        Args:
            registry: BoundingContractRegistry orchestrating B1-B10
        """
        self.registry = registry

    @property
    def tier_name(self) -> str:
        return "bounding"

    @property
    def order(self) -> int:
        # Order 2: After FTRA (order 1), before CBF (order 3)
        return 2

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        """Claim execute_trade_bounded action only."""
        return action == "execute_trade_bounded"

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        """Evaluate all enabled bounding contracts.

        Converts params dict to BoundedTradeRequest, runs registry.evaluate_all(),
        and converts ContractResult findings to Violation list.

        Args:
            action: Action name (must be "execute_trade_bounded")
            params: Action parameters containing trade details

        Returns:
            List of Violation for failed contracts
        """
        # Convert params to BoundedTradeRequest (reject bool/missing numerics fail-closed)
        try:
            raw_amount = params.get("amount")
            if isinstance(raw_amount, bool) or raw_amount is None:
                raise ValueError(
                    f"amount must be a finite positive number, got {raw_amount!r}"
                )
            raw_window = params.get("rollback_window_seconds", 300)
            if isinstance(raw_window, bool) or not isinstance(raw_window, int):
                if isinstance(raw_window, float) and raw_window.is_integer():
                    raw_window = int(raw_window)
                else:
                    raise ValueError(
                        f"rollback_window_seconds must be a positive integer, got {raw_window!r}"
                    )
            request = BoundedTradeRequest(
                symbol=params.get("symbol", ""),
                amount=float(raw_amount),
                side=params.get("side", "buy"),
                venue=params.get("venue", ""),
                counterparty=params.get("counterparty"),
                trader_role=params.get("trader_role", "autonomous"),
                jurisdiction=params.get("jurisdiction"),
                rollback_window_seconds=raw_window,
                idempotency_key=params.get("idempotency_key"),
            )
        except (ValueError, TypeError, KeyError) as e:
            logger.error("Failed to construct BoundedTradeRequest from params: %s", e)
            return [
                Violation(
                    tier=self.tier_name,
                    code="INVALID_REQUEST_PARAMS",
                    message=f"Invalid parameters for execute_trade_bounded: {e}",
                    kind=ViolationKind.HARD,
                )
            ]

        # Evaluate all contracts via registry; a closed B10 rollback window
        # comes back as a HITL result and parks the request for approval.
        results = self.registry.evaluate_all(
            request, current_drawdown=bound_drawdown_fraction(params)
        )
        return [
            self._contract_result_to_violation(result)
            for result in results
            if not result.admitted
        ]

    def _contract_result_to_violation(self, result: ContractResult) -> Violation:
        """Convert ContractResult to Violation.

        Args:
            result: ContractResult from bounding contract evaluation

        Returns:
            Violation with appropriate code and kind
        """
        # Determine kind based on severity
        # INFRASTRUCTURE → ViolationKind.INFRASTRUCTURE (503, no refusal receipt)
        # HARD_BLOCK → ViolationKind.HARD (fail-closed, must abort)
        # HITL_ESCALATE → ViolationKind.HITL (parks in DeferQueue for human review)
        infra_dependency: str | None = None
        infra_error_code: str | None = None
        if result.severity == ContractSeverity.INFRASTRUCTURE:
            kind = ViolationKind.INFRASTRUCTURE
            infra_dependency = "bounding"
            infra_error_code = "bounding_provider_unavailable"
        elif result.severity == ContractSeverity.HITL_ESCALATE:
            kind = ViolationKind.HITL
        else:  # HARD_BLOCK
            kind = ViolationKind.HARD

        # Build violation message from findings
        if result.findings:
            # Use first finding's "reason" as primary message
            primary_finding = result.findings[0]
            message = primary_finding.get("reason", "Bounding contract failed")

            # Append additional context if available
            context_parts = []
            if "symbol" in primary_finding:
                context_parts.append(f"symbol={primary_finding['symbol']}")
            if "amount_usd" in primary_finding:
                context_parts.append(f"amount=${primary_finding['amount_usd']:,.2f}")
            if "limit_usd" in primary_finding:
                context_parts.append(f"limit=${primary_finding['limit_usd']:,.2f}")

            if context_parts:
                message = f"{message} ({', '.join(context_parts)})"
        else:
            message = f"Contract {result.contract_id} rejected request"

        return Violation(
            tier=self.tier_name,
            code=result.code
            or f"BOUNDING_{result.contract_id}_{result.severity.value}",
            message=message,
            kind=kind,
            infra_dependency=infra_dependency,
            infra_error_code=infra_error_code,
        )

    def resolve_assembled_dependency(self, subkey: str) -> Any:
        """Delegate assembled bounding-threshold reads to ``self.registry``."""
        return resolve_assembled_from(self.registry, subkey)
